use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use sha2::{Digest, Sha256};
use zip::{ZipReadOptions, read::Config as ZipConfig, unstable::read::ZipIterable};

use crate::apfs::{self, ApfsFileReport, ApfsReport, ApfsStatus};
use crate::clr::{self, ClrControlFlowPage, ClrInstructionPage, ClrMethodPage};
use crate::dex::{self, DexInspection, DexIssue, DexStatus};
use crate::dmg::{self, DmgInspection};
use crate::dyld_cache::{self, DyldCacheInspection};
use crate::dyld_view::{self, DyldView};
use crate::fileset_view::{self, FilesetView};
use crate::hfs::{self, HfsCursor, HfsPage, HfsVolume};
use crate::image::{Image, ImageInfo};
use crate::img4::{self, Img4Info};
use crate::img4_decode::{self, DecodeOutcome, DecodedPayload};
use crate::iso9660::{self, DiscEntry, DiscPage, DiscStatus, Layout};
use crate::jvm::{self, JvmClass, JvmError, JvmInstructionPage};
use crate::macho_fileset::{self, MachFilesetInspection};
use crate::macho_slice_view::{self, MachoSliceView};
use crate::orbis_pkg::{self, OrbisPkgEntry, OrbisPkgInfo, OrbisPkgStatus};
use crate::playstation_pkg::{self, PlayStationPkgInfo};
use crate::playstation_sfo::{self, PlayStationSfoInfo};
use crate::ps_tim;
use crate::ps_vag;
use crate::psx;
use crate::slb2::{self, Slb2Info};
use crate::wasm::{self, WasmModulePage};
use crate::{xbe, xdvdfs};

mod embedded_media;
mod ps_tim_media;
mod ps_vag_media;
pub use ps_tim_media::{
    DEFAULT_TIM_PNG_BYTES, DEFAULT_TIM_SCAN_BYTES, DEFAULT_TIM_SCAN_LIMIT, MaterializedTim,
    TimScanPage, decode_ps_tim, scan_ps_tim,
};
pub use ps_vag_media::{
    DEFAULT_VAG_SCAN_BYTES, DEFAULT_VAG_SCAN_LIMIT, DEFAULT_VAG_WAV_BYTES, MaterializedVag,
    VagScanPage, decode_ps_vag, scan_ps_vag,
};

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    Zip,
    Elf,
    Pe,
    PsxExe,
    PsTim,
    PsVag,
    Xbe,
    MachO,
    MachOFileset,
    MachOFilesetView,
    MachOSliceView,
    Wasm,
    Dex,
    Img4,
    Slb2,
    OrbisPkg,
    #[serde(rename = "playstation_pkg")]
    PlayStationPkg,
    #[serde(rename = "playstation_sfo")]
    PlayStationSfo,
    Dmg,
    EncryptedDmg,
    DyldCache,
    DyldCacheView,
    /// A raw firmware view (`raw_firmware`): iBoot, SEP child, ...
    RawFirmwareView,
    HfsVolume,
    Apfs,
    Iso9660,
    Xdvdfs,
    JavaClass,
    /// A static archive in the `ar` format (`.a`, MSVC `.lib`).
    ArArchive,
    /// A COFF object (`.obj`, MinGW `.o`) or a short import object.
    CoffObject,
    /// A 16-bit NE executable after an MZ stub (Windows 3.x, OS/2 1.x).
    Ne,
    /// An LE linear executable (Windows 3.x/9x VxD, OS/2 2.x).
    Le,
    /// A 32-bit LX executable (OS/2 2.x and later).
    Lx,
    Unknown,
}

#[derive(Serialize)]
pub struct ArchiveEntry {
    pub index: usize,
    pub name: String,
    pub size: u64,
    pub compressed_size: u64,
    pub is_directory: bool,
    pub headers: ZipMemberHeaders,
}

#[derive(Serialize)]
pub struct ZipMemberHeaders {
    pub local_header_offset: u64,
    pub central_directory_offset: u64,
    pub flags: u16,
    pub compression_method: u16,
    pub declared_crc32: u32,
}

fn zip_member_headers(entry: &zip::read::ZipFileEntry<'_>) -> ZipMemberHeaders {
    // Keep the encoded method number even when there is no decoder in this build.
    #[allow(deprecated)]
    let compression_method = entry.compression().to_u16();
    ZipMemberHeaders {
        local_header_offset: entry.header_start(),
        central_directory_offset: entry.central_header_start(),
        flags: entry.flags().as_u16(),
        compression_method,
        declared_crc32: entry.crc32(),
    }
}

#[derive(Serialize)]
pub struct ArchiveInfo {
    pub total_entries: usize,
    pub offset: usize,
    pub entries: Vec<ArchiveEntry>,
    pub has_more: bool,
    pub next_offset: Option<usize>,
}

#[derive(Serialize)]
pub struct FatSlice {
    pub index: usize,
    pub cpu_type: u32,
    pub cpu_subtype: u32,
    pub offset: u64,
    pub size: u64,
}

#[derive(Serialize)]
pub struct FatInfo {
    pub total_slices: usize,
    pub offset: usize,
    pub slices: Vec<FatSlice>,
    pub has_more: bool,
    pub next_offset: Option<usize>,
}

#[derive(Serialize)]
pub struct ArtifactInfo {
    pub path: String,
    pub size: u64,
    pub kind: ArtifactKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image: Option<ImageInfo>,
    /// Present when the file has a native executable magic but its headers
    /// could not be parsed, or when its code is declared encrypted. The
    /// recognized `kind` is still an observation. No image layout is inferred.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_status: Option<ImageUnavailable>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archive: Option<ArchiveInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fat: Option<FatInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub macho_fileset: Option<MachFilesetInspection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fileset_view: Option<FilesetView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub macho_slice_view: Option<MachoSliceView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub img4: Option<Img4Info>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slb2: Option<Slb2Info>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub orbis_pkg: Option<OrbisPkgInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub playstation_pkg: Option<PlayStationPkgInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub playstation_sfo: Option<PlayStationSfoInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dmg: Option<DmgInspection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted_dmg: Option<EncryptedDmgHeader>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dyld_cache: Option<DyldCacheInspection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dyld_view: Option<DyldView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hfs: Option<HfsVolume>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub apfs: Option<ApfsReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iso9660: Option<DiscPage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xdvdfs: Option<xdvdfs::DiscPage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xbe: Option<XbePage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub r5900_elf: Option<R5900ElfPage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ps3_ppu_elf: Option<crate::image::PpuElfPage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ps3_spu_elf: Option<SpuElfPage>,
    /// ARM64X, ARM64EC or x86 CHPE metadata of a hybrid PE image.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pe_hybrid: Option<crate::image::pe_hybrid::PeHybridReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ps_tim: Option<ps_tim::TimInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ps_vag: Option<ps_vag::VagInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wasm: Option<WasmModulePage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dex: Option<DexInspection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jvm: Option<JvmReport<JvmClass>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clr: Option<ClrReport<ClrMethodPage>>,
    /// Members of an `ar` static archive or import library.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ar_archive: Option<crate::ar_archive::ArPage>,
    /// How a relocatable object (ELF `ET_REL`, COFF object) is analyzed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relocatable: Option<RelocatableNote>,
    /// Set for a resource-only PE image (such as a `.mui` file): it has no
    /// code to analyse, and the message names the resources command.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_only: Option<&'static str>,
    /// The observed PE header identity (see `pe_header`). Not serialized
    /// with the rest: `inspect` prints its summary, or the whole report on
    /// request, through [`crate::pe_header::shape`].
    #[serde(skip)]
    pub pe_header: Option<crate::pe_header::PeHeaderReport>,
    /// The header fields of an NE, LE or LX executable, which is unsupported.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub legacy_executable: Option<crate::pe_header::legacy::LegacyExecutable>,
}

/// A relocatable object has no image layout until it is linked. `status`
/// is `laid_out_on_analysis` when zword lays it out (see `elf_rel` and
/// `coff_obj`) and `unsupported` otherwise.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RelocatableNote {
    pub status: &'static str,
    pub architecture: String,
    pub message: String,
}

/// An explicit state for a recognized native image that cannot be analyzed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ImageUnavailable {
    /// `unsupported`, or `malformed` when the recognized format distinguishes it.
    pub status: &'static str,
    pub reason: String,
}

#[derive(Serialize)]
pub struct R5900ElfPage {
    pub status: &'static str,
    pub elf_flags: u32,
    pub flags_file_offset: u64,
    pub code_scope: &'static str,
    pub offset: usize,
    pub total_regions: usize,
    pub regions: Vec<R5900CodeRegion>,
    pub next_offset: Option<usize>,
}

#[derive(Serialize)]
pub struct R5900CodeRegion {
    pub start: u64,
    pub end: u64,
    pub start_file_offset: u64,
}

#[derive(Serialize)]
pub struct SpuElfPage {
    pub native_status: &'static str,
    pub code_scope: &'static str,
    pub local_store_bytes: u64,
    pub offset: usize,
    pub total_regions: usize,
    pub regions: Vec<R5900CodeRegion>,
    pub next_offset: Option<usize>,
}

impl SpuElfPage {
    fn new(image: &Image, offset: usize, limit: usize) -> Result<Self> {
        let checked = image.cell_code_ranges();
        let ranges = checked.unwrap_or_default();
        let regions = elf_code_regions(image, ranges, offset, limit)?;
        let end = offset.saturating_add(regions.len());
        Ok(Self {
            native_status: if checked.is_some() {
                "available"
            } else {
                "unsupported"
            },
            code_scope: if checked.is_some() {
                "executable_sections"
            } else {
                "unavailable"
            },
            local_store_bytes: crate::cell_decode::CellIsa::Spu.address_space_end(),
            offset,
            total_regions: ranges.len(),
            regions,
            next_offset: (limit > 0 && end < ranges.len()).then_some(end),
        })
    }
}

fn elf_code_regions(
    image: &Image,
    ranges: &[std::ops::Range<u64>],
    offset: usize,
    limit: usize,
) -> Result<Vec<R5900CodeRegion>> {
    ranges
        .iter()
        .skip(offset)
        .take(limit)
        .map(|range| {
            Ok(R5900CodeRegion {
                start: range.start,
                end: range.end,
                start_file_offset: image.read_code_evidence(range.start, 1)?.file_offset,
            })
        })
        .collect()
}

impl R5900ElfPage {
    fn new(image: &Image, elf_flags: u32, offset: usize, limit: usize) -> Result<Self> {
        let checked = image.r5900_code_ranges();
        let ranges = checked.unwrap_or_default();
        let regions = elf_code_regions(image, ranges, offset, limit)?;
        let end = offset.saturating_add(regions.len());
        Ok(Self {
            status: if checked.is_some() {
                "complete"
            } else {
                "partial"
            },
            elf_flags,
            flags_file_offset: 36,
            code_scope: if elf_flags & crate::mips::R5900_ABI2 != 0 {
                "emotion_engine_text_sections"
            } else if checked.is_some() {
                "executable_sections"
            } else {
                "executable_loads"
            },
            offset,
            total_regions: ranges.len(),
            regions,
            next_offset: (limit > 0 && end < ranges.len()).then_some(end),
        })
    }
}

#[derive(Serialize)]
pub struct XbePage {
    pub status: &'static str,
    #[serde(flatten)]
    pub header: xbe::XbeInfo,
    pub exports: xbe::XbeExportTable,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub non_kernel_import_reason: Option<&'static str>,
    pub offset: usize,
    pub total_sections: usize,
    pub total_kernel_thunks: usize,
    pub total_exports: usize,
    pub next_offset: Option<usize>,
}

impl XbePage {
    fn new(
        mut header: xbe::XbeInfo,
        mut exports: xbe::XbeExportTable,
        offset: usize,
        limit: usize,
    ) -> Self {
        let total_sections = header.sections.len();
        let total_kernel_thunks = header.kernel_thunks.entries.len();
        let total_exports = exports.entries.len();
        let total = total_sections.max(total_kernel_thunks).max(total_exports);
        let non_kernel_import_reason = (header.non_kernel_import_directory != 0)
            .then_some("non-kernel import directory entries are unparsed");
        header.sections = header
            .sections
            .into_iter()
            .skip(offset)
            .take(limit)
            .collect();
        header.kernel_thunks.entries = header
            .kernel_thunks
            .entries
            .into_iter()
            .skip(offset)
            .take(limit)
            .collect();
        exports.entries = exports
            .entries
            .into_iter()
            .skip(offset)
            .take(limit)
            .collect();
        let end = offset.saturating_add(limit);
        Self {
            status: match (
                header.kernel_thunks.status,
                non_kernel_import_reason,
                exports.status,
            ) {
                (
                    xbe::KernelThunkStatus::Complete | xbe::KernelThunkStatus::Absent,
                    None,
                    xbe::XbeExportStatus::Complete | xbe::XbeExportStatus::Absent,
                ) => "complete",
                _ => "partial",
            },
            header,
            exports,
            non_kernel_import_reason,
            offset,
            total_sections,
            total_kernel_thunks,
            total_exports,
            next_offset: (limit != 0 && end < total).then_some(end),
        }
    }
}

impl ImageUnavailable {
    fn unsupported(reason: String) -> Self {
        Self {
            status: "unsupported",
            reason,
        }
    }
}

#[derive(Serialize)]
pub struct EncryptedDmgHeader {
    pub file_offset: u64,
    pub signature: &'static str,
}

#[derive(Serialize)]
pub struct ClrReport<T> {
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Serialize)]
pub struct JvmReport<T> {
    pub status: &'static str,
    #[serde(flatten)]
    pub data: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Serialize)]
pub struct MaterializedEntry {
    pub archive: String,
    pub entry_index: usize,
    pub entry_name: String,
    pub path: String,
    pub size: u64,
    pub sha256: String,
    pub kind: ArtifactKind,
    /// Where a ZIP member's bytes were read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<ZipMemberSource>,
    /// Where an `ar` archive member's bytes were read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ar_member: Option<crate::ar_archive::ArMember>,
    /// How the member maps to original optical image sectors.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disc_member: Option<DiscMemberSource>,
    /// Original sector geometry and record of an Xbox disc member.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xdvdfs_member: Option<XdvdfsMemberSource>,
    /// Original visible entry, table row, and metadata prefix in a PS4 CNT package.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub orbis_pkg_member: Option<OrbisPkgEntry>,
}

#[derive(Serialize)]
pub struct ZipMemberSource {
    pub headers: ZipMemberHeaders,
    pub stored_offset: u64,
    pub stored_size: u64,
}

#[derive(Serialize)]
pub struct DiscMemberSource {
    pub layout: Layout,
    pub sector_size: u64,
    pub sector_data_offset: u64,
    pub entry: DiscEntry,
}

#[derive(Serialize)]
pub struct XdvdfsMemberSource {
    pub layout: xdvdfs::Layout,
    pub sector_size: u64,
    pub entry: xdvdfs::DiscEntry,
}

#[derive(Serialize)]
pub struct MaterializedSlice {
    pub container: String,
    pub slice_index: usize,
    pub path: String,
    pub size: u64,
    pub sha256: String,
    pub kind: ArtifactKind,
    pub source_offset: u64,
}

#[derive(Serialize)]
pub struct MaterializedImg4Payload {
    pub offset: u64,
    pub path: PathBuf,
    pub size: u64,
    pub sha256: String,
    pub kind: ArtifactKind,
}

#[derive(Serialize)]
pub struct MaterializedDecodedImg4Payload {
    pub path: PathBuf,
    pub size: u64,
    pub sha256: String,
    pub kind: ArtifactKind,
    pub decoded: DecodedPayload,
}

#[derive(Serialize)]
pub struct MaterializedXaAudio {
    pub path: PathBuf,
    pub size: u64,
    pub sha256: String,
    pub media_type: &'static str,
    pub decoded: crate::xa_audio::DecodeReport,
}

#[derive(Serialize)]
pub struct MaterializedDmgVolume {
    pub path: PathBuf,
    pub size: u64,
    pub sha256: String,
    pub kind: ArtifactKind,
    pub volume: dmg::DmgVolume,
}

#[derive(Serialize)]
pub struct MaterializedHfsFile {
    pub path: PathBuf,
    pub size: u64,
    pub sha256: String,
    pub kind: ArtifactKind,
    pub locator: HfsCursor,
}

#[derive(Serialize)]
pub struct MaterializedApfsFile {
    pub path: PathBuf,
    pub size: u64,
    pub sha256: String,
    pub kind: ArtifactKind,
}

#[derive(Debug)]
struct ApfsFileUnavailable(ApfsFileReport);

impl std::fmt::Display for ApfsFileUnavailable {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(
            self.0
                .reason
                .as_deref()
                .unwrap_or("APFS file is unavailable"),
        )
    }
}

impl std::error::Error for ApfsFileUnavailable {}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);
const GENERATED_TEMP_DIRECTORY: &str = ".zword-generated-tmp";
const MAX_GENERATED_TEMP_ENTRIES: usize = 512;
const MAX_ARCHIVE_PAGE_SIZE: usize = 1_000;
const MAX_APK_ARCHIVE_ENTRIES: usize = 1_000_000;
const MAX_APK_DEX_MEMBERS: usize = 1_000;
const ENCRYPTED_DMG_MAGIC: &str = "encrcdsa";
const MAX_MEMBER_PATH_BYTES: usize = 4_096;
const MAX_MATERIALIZED_BYTES: u64 = 64 * 1024 * 1024 * 1024;
pub const MAX_DEX_BYTES: u64 = 64 * 1024 * 1024;
const DEX_INPUT_LIMIT: &str = "DEX input exceeds the 64 MiB inspection limit";
pub(crate) const MAX_CLASS_BYTES: u64 = 64 * 1024 * 1024;
const CLASS_INPUT_LIMIT: &str = "Java class input exceeds the 64 MiB inspection limit";
const MAX_CLR_BYTES: u64 = 64 * 1024 * 1024;
const CLR_INPUT_LIMIT: &str = "Managed PE input exceeds the 64 MiB inspection limit";

fn has_zip_magic(bytes: &[u8]) -> bool {
    matches!(
        bytes.get(..4),
        Some(b"PK\x03\x04" | b"PK\x05\x06" | b"PK\x07\x08")
    )
}

enum DiscLayout {
    Iso9660(Layout),
    Xdvdfs(xdvdfs::Layout),
}

fn detect_disc(file: &mut File, length: u64) -> Result<(ArtifactKind, Option<DiscLayout>)> {
    use xdvdfs::DescriptorMatch;

    let xbox = xdvdfs::recognize(file, length)?;
    if let Some(DescriptorMatch::BothMarkers(layout)) = xbox {
        // A full Xbox disc can present a separate video filesystem first.
        return Ok((ArtifactKind::Xdvdfs, Some(DiscLayout::Xdvdfs(layout))));
    }
    if let Some(layout) = iso9660::detect(file, length)? {
        return Ok((ArtifactKind::Iso9660, Some(DiscLayout::Iso9660(layout))));
    }
    if let Some(DescriptorMatch::LeadingMarker(layout)) = xbox {
        return Ok((ArtifactKind::Xdvdfs, Some(DiscLayout::Xdvdfs(layout))));
    }
    Ok((ArtifactKind::Unknown, None))
}

pub fn kind(path: &Path) -> Result<ArtifactKind> {
    let mut file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let length = file.metadata()?.len();
    Ok(classify(&mut file, length)?.0)
}

fn classify(file: &mut File, length: u64) -> Result<(ArtifactKind, Option<DiscLayout>)> {
    let mut head = [0_u8; 36];
    let n = file.read(&mut head)?;
    let bytes = &head[..n];
    let kind = if bytes.starts_with(b"\x7fELF") {
        ArtifactKind::Elf
    } else if bytes.starts_with(b"MZ") {
        use crate::pe_header::legacy::{self, LegacyFormat};
        match legacy::probe(file)? {
            Some((LegacyFormat::Ne, _)) => ArtifactKind::Ne,
            Some((LegacyFormat::Le, _)) => ArtifactKind::Le,
            Some((LegacyFormat::Lx, _)) => ArtifactKind::Lx,
            None => ArtifactKind::Pe,
        }
    } else if bytes.starts_with(psx::MAGIC) {
        ArtifactKind::PsxExe
    } else if bytes.starts_with(xbe::MAGIC) {
        ArtifactKind::Xbe
    } else if bytes.starts_with(b"\0asm") {
        ArtifactKind::Wasm
    } else if bytes.starts_with(slb2::MAGIC) {
        ArtifactKind::Slb2
    } else if bytes.starts_with(orbis_pkg::MAGIC) {
        ArtifactKind::OrbisPkg
    } else if bytes.starts_with(playstation_pkg::MAGIC) {
        ArtifactKind::PlayStationPkg
    } else if bytes.starts_with(playstation_sfo::MAGIC) {
        ArtifactKind::PlayStationSfo
    } else if bytes.starts_with(ENCRYPTED_DMG_MAGIC.as_bytes()) {
        ArtifactKind::EncryptedDmg
    } else if dex::recognizes(bytes) {
        ArtifactKind::Dex
    } else if has_zip_magic(bytes) {
        ArtifactKind::Zip
    } else if bytes.starts_with(b"\xca\xfe\xba\xbe") {
        // Java class files share this magic with big-endian fat Mach-O. A
        // plausible class header wins only when the bounded fat table fails
        // validation; actual universal images retain their existing path.
        let class_header = n >= 10
            && (45..=100).contains(&u16::from_be_bytes([head[6], head[7]]))
            && u16::from_be_bytes([head[8], head[9]]) != 0;
        file.seek(SeekFrom::Start(0))?;
        if class_header && inspect_fat_macho(file, 0, 0).is_err() {
            ArtifactKind::JavaClass
        } else {
            ArtifactKind::MachO
        }
    } else if macho_fileset::has_magic(bytes) {
        ArtifactKind::MachOFileset
    } else if fileset_view::has_magic(bytes) {
        ArtifactKind::MachOFilesetView
    } else if macho_slice_view::has_magic(bytes) {
        ArtifactKind::MachOSliceView
    } else if bytes.len() >= 4
        && matches!(
            &bytes[..4],
            b"\xfe\xed\xfa\xce"
                | b"\xce\xfa\xed\xfe"
                | b"\xfe\xed\xfa\xcf"
                | b"\xcf\xfa\xed\xfe"
                | b"\xbe\xba\xfe\xca"
                | b"\xca\xfe\xba\xbf"
                | b"\xbf\xba\xfe\xca"
        )
    {
        ArtifactKind::MachO
    } else if dyld_cache::has_magic(bytes) {
        ArtifactKind::DyldCache
    } else if dyld_view::has_magic(bytes) {
        ArtifactKind::DyldCacheView
    } else if crate::raw_firmware::has_view_magic(bytes) {
        ArtifactKind::RawFirmwareView
    } else if ps_tim::signature(bytes) && standalone_tim(file, length)? {
        ArtifactKind::PsTim
    } else if ps_vag::signature(bytes) && standalone_vag(file, length)? {
        ArtifactKind::PsVag
    } else if img4::probe(file, 0, length)?.is_some() {
        ArtifactKind::Img4
    } else if dmg::probe(file)? {
        ArtifactKind::Dmg
    } else if apfs::is_apfs(bytes) {
        ArtifactKind::Apfs
    } else if hfs::probe(file, 0, length)?.is_some() {
        ArtifactKind::HfsVolume
    } else if crate::ar_archive::has_magic(bytes) {
        ArtifactKind::ArArchive
    } else if {
        let mut head = [0_u8; 64];
        file.seek(SeekFrom::Start(0))?;
        let read = file.read(&mut head)?;
        crate::coff_obj::probe(&head[..read], length).is_some()
    } {
        ArtifactKind::CoffObject
    } else {
        return detect_disc(file, length);
    };
    Ok((kind, None))
}

pub fn inspect(path: &Path, limit: usize) -> Result<ArtifactInfo> {
    inspect_page(path, 0, limit)
}

fn standalone_tim(file: &mut File, length: u64) -> Result<bool> {
    match ps_tim::inspect(file, 0, length) {
        Ok(info) => Ok(info.end_offset == length),
        Err(ps_tim::TimError::Io(error)) => Err(error.into()),
        Err(_) => Ok(false),
    }
}

fn standalone_vag(file: &mut File, length: u64) -> Result<bool> {
    match ps_vag::inspect(file, 0, length) {
        Ok(info) => Ok(info.end_offset == length),
        Err(ps_vag::VagError::Io(error)) => Err(error.into()),
        Err(_) => Ok(false),
    }
}

/// The members of a ZIP-family archive whose names contain `text` (ASCII
/// case ignored), paged among the matches. `total_entries` counts matches;
/// each row keeps the member's own index for `materialize_member`.
pub fn archive_members_containing(
    path: &Path,
    text: &str,
    offset: usize,
    limit: usize,
) -> Result<ArchiveInfo> {
    if limit > MAX_ARCHIVE_PAGE_SIZE {
        bail!("archive page limit exceeds {MAX_ARCHIVE_PAGE_SIZE}");
    }
    let needle = text.to_ascii_lowercase();
    let mut zip = ZipIterable::try_new(File::open(path)?, ZipConfig::default())?;
    let mut entries = Vec::new();
    let mut matched = 0_usize;
    for (index, entry) in zip.files()?.enumerate() {
        let entry = entry?;
        let name = entry.name()?;
        if name.len() > MAX_MEMBER_PATH_BYTES {
            bail!("ZIP member {index} path exceeds {MAX_MEMBER_PATH_BYTES} bytes");
        }
        if !name.to_ascii_lowercase().contains(&needle) {
            continue;
        }
        if matched >= offset && entries.len() < limit {
            entries.push(ArchiveEntry {
                index,
                name: name.into_owned(),
                size: entry.size(),
                compressed_size: entry.compressed_size(),
                is_directory: entry.is_dir(),
                headers: zip_member_headers(&entry),
            });
        }
        matched += 1;
    }
    let end = offset.saturating_add(entries.len()).min(matched);
    Ok(ArchiveInfo {
        total_entries: matched,
        offset,
        entries,
        has_more: end < matched,
        next_offset: (limit != 0 && end < matched).then_some(end),
    })
}

/// Page standard root DEX members of an Android ZIP archive in multidex
/// load order. Each row retains its original central-directory index for
/// materialization. Duplicate names make selection ambiguous even when a
/// duplicate lies outside the requested page.
pub fn apk_dex_members(path: &Path, offset: usize, limit: usize) -> Result<ArchiveInfo> {
    if limit > MAX_ARCHIVE_PAGE_SIZE {
        bail!("archive page limit exceeds {MAX_ARCHIVE_PAGE_SIZE}");
    }
    let mut zip = ZipIterable::try_new(File::open(path)?, ZipConfig::default())?;
    if zip.len() > MAX_APK_ARCHIVE_ENTRIES {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("APK central directory exceeds {MAX_APK_ARCHIVE_ENTRIES} entries"),
        )
        .into());
    }
    let mut members = BTreeMap::new();
    for (index, entry) in zip.files()?.enumerate() {
        let entry = entry?;
        let name = entry.name()?;
        if name.len() > MAX_MEMBER_PATH_BYTES {
            bail!("ZIP member {index} path exceeds {MAX_MEMBER_PATH_BYTES} bytes");
        }
        let Some(ordinal) = apk_dex_ordinal(&name) else {
            continue;
        };
        if entry.is_dir() {
            continue;
        }
        let row = ArchiveEntry {
            index,
            name: name.into_owned(),
            size: entry.size(),
            compressed_size: entry.compressed_size(),
            is_directory: false,
            headers: zip_member_headers(&entry),
        };
        if let Some(previous) = members.insert(ordinal, row) {
            bail!(
                "duplicate APK DEX member {:?} at ZIP indexes {} and {index}",
                previous.name,
                previous.index
            );
        }
        if members.len() > MAX_APK_DEX_MEMBERS {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("APK exceeds {MAX_APK_DEX_MEMBERS} standard DEX members"),
            )
            .into());
        }
    }
    let total_entries = members.len();
    let entries: Vec<_> = members.into_values().skip(offset).take(limit).collect();
    let end = offset.saturating_add(entries.len());
    Ok(ArchiveInfo {
        total_entries,
        offset,
        entries,
        has_more: end < total_entries,
        next_offset: (limit != 0 && end < total_entries).then_some(end),
    })
}

fn apk_dex_ordinal(name: &str) -> Option<u32> {
    let number = name.strip_prefix("classes")?.strip_suffix(".dex")?;
    if number.is_empty() {
        return Some(1);
    }
    if number.starts_with('0') || !number.bytes().all(|digit| digit.is_ascii_digit()) {
        return None;
    }
    number.parse().ok().filter(|&ordinal| ordinal >= 2)
}

pub fn inspect_page(path: &Path, offset: usize, limit: usize) -> Result<ArtifactInfo> {
    if limit > MAX_ARCHIVE_PAGE_SIZE {
        bail!("archive page limit exceeds {MAX_ARCHIVE_PAGE_SIZE}");
    }
    let mut file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let metadata = file.metadata()?;
    let file_len = metadata.len();
    let (kind, disc) = classify(&mut file, file_len)?;
    let ps_tim = (kind == ArtifactKind::PsTim)
        .then(|| ps_tim::inspect(&mut file, 0, file_len))
        .transpose()?;
    let ps_vag = (kind == ArtifactKind::PsVag)
        .then(|| ps_vag::inspect(&mut file, 0, file_len))
        .transpose()?;
    // A recognized magic with unparseable headers is an explicit unsupported
    // state of this artifact. It is not a failure of the inspection request.
    let mut image_status = None;
    let fat = if kind == ArtifactKind::MachO {
        match inspect_fat_macho(&mut File::open(path)?, offset, limit) {
            Ok(fat) => fat,
            Err(error) if is_io_failure(&error) => return Err(error),
            Err(error) => {
                image_status = Some(ImageUnavailable::unsupported(format!(
                    "universal Mach-O table could not be parsed: {error:#}"
                )));
                None
            }
        }
    } else {
        None
    };
    let mut xbe = None;
    let mut r5900_elf = None;
    let mut ps3_ppu_elf = None;
    let mut ps3_spu_elf = None;
    let mut pe_hybrid = None;
    let image = match kind {
        ArtifactKind::Xbe => {
            let mut file = File::open(path)?;
            match xbe::parse(&mut file, metadata.len()) {
                Ok(header) => {
                    let image = crate::image::xbe_image_info(&header);
                    let exports = xbe::parse_exports(&mut file, &header)?;
                    xbe = Some(XbePage::new(header, exports, offset, limit));
                    Some(image)
                }
                Err(error) if is_io_failure(&error) => return Err(error),
                Err(error) => {
                    image_status = Some(ImageUnavailable {
                        status: if matches!(
                            error.downcast_ref::<xbe::ParseError>(),
                            Some(xbe::ParseError::Unsupported(_))
                        ) {
                            "unsupported"
                        } else {
                            "malformed"
                        },
                        reason: format!("{error:#}"),
                    });
                    None
                }
            }
        }
        ArtifactKind::Elf | ArtifactKind::Pe | ArtifactKind::MachO | ArtifactKind::PsxExe
            if fat.is_none() && image_status.is_none() =>
        {
            match Image::open(path) {
                Ok(image) => {
                    if let Some(flags) = image.r5900_elf_flags() {
                        r5900_elf = Some(R5900ElfPage::new(&image, flags, offset, limit)?);
                    }
                    ps3_ppu_elf = image.ps3_ppu_page(offset, limit)?;
                    if image.info.architecture == crate::cell_decode::CellIsa::Spu.architecture() {
                        ps3_spu_elf = Some(SpuElfPage::new(&image, offset, limit)?);
                    }
                    pe_hybrid =
                        crate::image::pe_hybrid::report(image.pe_hybrid_status(), offset, limit);
                    if let Some(encryption) = &image.info.encryption {
                        image_status =
                            Some(ImageUnavailable::unsupported(encryption.reason.clone()));
                    }
                    Some(image.info)
                }
                Err(error) if is_io_failure(&error) => return Err(error),
                Err(error) => {
                    image_status = Some(match error.downcast_ref::<psx::ParseError>() {
                        Some(psx::ParseError::Malformed(_)) => ImageUnavailable {
                            status: "malformed",
                            reason: error.to_string(),
                        },
                        Some(psx::ParseError::Unsupported(_)) => {
                            ImageUnavailable::unsupported(error.to_string())
                        }
                        None => ImageUnavailable::unsupported(format!(
                            "native image headers could not be parsed: {error:#}"
                        )),
                    });
                    None
                }
            }
        }
        _ => None,
    };
    let archive = if kind == ArtifactKind::Zip {
        let file = File::open(path)?;
        let mut zip = ZipIterable::try_new(file, ZipConfig::default())?;
        let total_entries = zip.len();
        let end = offset.saturating_add(limit).min(total_entries);
        let mut entries = Vec::with_capacity(end.saturating_sub(offset));
        let scan_end = if offset < end { end } else { 0 };
        for (index, entry) in zip.files()?.take(scan_end).enumerate() {
            let entry = entry?;
            if index < offset {
                continue;
            }
            let name = entry.name()?.into_owned();
            if name.len() > MAX_MEMBER_PATH_BYTES {
                bail!("ZIP member {index} path exceeds {MAX_MEMBER_PATH_BYTES} bytes");
            }
            entries.push(ArchiveEntry {
                index,
                name,
                size: entry.size(),
                compressed_size: entry.compressed_size(),
                is_directory: entry.is_dir(),
                headers: zip_member_headers(&entry),
            });
        }
        Some(ArchiveInfo {
            total_entries,
            offset,
            entries,
            has_more: end < total_entries,
            next_offset: (limit != 0 && end < total_entries).then_some(end),
        })
    } else {
        None
    };
    let img4 = if kind == ArtifactKind::Img4 {
        Some(img4::inspect(path, 0, limit.min(64))?)
    } else {
        None
    };
    let slb2 = if kind == ArtifactKind::Slb2 {
        Some(slb2::inspect(
            &mut File::open(path)?,
            metadata.len(),
            offset,
            limit,
        )?)
    } else {
        None
    };
    let orbis_pkg = (kind == ArtifactKind::OrbisPkg)
        .then(|| orbis_pkg::inspect(&mut file, file_len, offset, limit))
        .transpose()?;
    let playstation_pkg = (kind == ArtifactKind::PlayStationPkg)
        .then(|| playstation_pkg::inspect(&mut file, file_len, offset, limit))
        .transpose()?;
    let playstation_sfo = (kind == ArtifactKind::PlayStationSfo)
        .then(|| playstation_sfo::inspect(&mut file, file_len, offset, limit))
        .transpose()?;
    let dmg = if kind == ArtifactKind::Dmg {
        Some(dmg::inspect(&mut File::open(path)?)?)
    } else {
        None
    };
    let encrypted_dmg = (kind == ArtifactKind::EncryptedDmg).then_some(EncryptedDmgHeader {
        file_offset: 0,
        signature: ENCRYPTED_DMG_MAGIC,
    });
    let dyld_cache = if kind == ArtifactKind::DyldCache {
        Some(dyld_cache::inspect(path, offset as u64, limit)?)
    } else {
        None
    };
    let dyld_view = if kind == ArtifactKind::DyldCacheView {
        dyld_view::read(path)?
    } else {
        None
    };
    let macho_fileset = if kind == ArtifactKind::MachOFileset {
        Some(macho_fileset::inspect(path, offset, limit)?)
    } else {
        None
    };
    let fileset_view = if kind == ArtifactKind::MachOFilesetView {
        fileset_view::read(path)?
    } else {
        None
    };
    let macho_slice_view = if kind == ArtifactKind::MachOSliceView {
        macho_slice_view::read(path)?
    } else {
        None
    };
    let hfs = if kind == ArtifactKind::HfsVolume {
        Some(open_hfs_volume(path)?.1)
    } else {
        None
    };
    let apfs = if kind == ArtifactKind::Apfs {
        Some(apfs::inspect(&mut File::open(path)?)?)
    } else {
        None
    };
    let (iso9660, xdvdfs) = match disc {
        Some(DiscLayout::Iso9660(layout)) => (
            Some(iso9660::inspect(
                &mut file, file_len, layout, offset, limit,
            )?),
            None,
        ),
        Some(DiscLayout::Xdvdfs(layout)) => (
            None,
            Some(xdvdfs::inspect(&mut file, file_len, layout, offset, limit)?),
        ),
        None => (None, None),
    };
    let wasm = if kind == ArtifactKind::Wasm {
        Some(wasm::inspect(path, offset, limit)?)
    } else {
        None
    };
    let dex = if kind == ArtifactKind::Dex {
        Some(match open_dex_bytes(path) {
            Ok(bytes) => dex::inspect(&bytes, offset, limit, offset, limit),
            Err(error) if error.kind() == io::ErrorKind::Unsupported => DexInspection {
                status: DexStatus::Unsupported,
                issue: Some(DexIssue {
                    offset: None,
                    message: DEX_INPUT_LIMIT,
                }),
                coverage: "DEX magic only",
                header: None,
                classes: None,
                methods: None,
            },
            Err(error) => return Err(error.into()),
        })
    } else {
        None
    };
    let jvm = if kind == ArtifactKind::JavaClass {
        Some(jvm_report(path, |bytes| {
            jvm::inspect_jvm(bytes, offset, limit)
        })?)
    } else {
        None
    };
    let ar_archive = if kind == ArtifactKind::ArArchive {
        match crate::ar_archive::page(&mut File::open(path)?, offset, limit) {
            Ok(page) => Some(page),
            Err(error) if is_io_failure(&error) => return Err(error),
            Err(error) => {
                image_status = Some(ImageUnavailable::unsupported(format!(
                    "ar archive could not be read: {error:#}"
                )));
                None
            }
        }
    } else {
        None
    };
    let relocatable = relocatable_note(path, kind)?;
    let legacy_executable = match kind {
        ArtifactKind::Ne | ArtifactKind::Le | ArtifactKind::Lx => {
            let mut file = File::open(path)?;
            match crate::pe_header::legacy::probe(&mut file)? {
                Some((format, lfanew)) => {
                    let legacy = crate::pe_header::legacy::read(&mut file, format, lfanew)?;
                    image_status = Some(ImageUnavailable::unsupported(legacy.reason.to_owned()));
                    Some(legacy)
                }
                None => None,
            }
        }
        _ => None,
    };
    let pe_header = if kind == ArtifactKind::Pe {
        Some(crate::pe_header::read(path)?)
    } else {
        None
    };
    let clr = if image
        .as_ref()
        .is_some_and(|image| image.cli_directory.is_some())
    {
        Some(clr_report(
            path,
            |bytes| clr::inspect(bytes, offset, limit),
            |page| page.status,
        )?)
    } else {
        None
    };
    Ok(ArtifactInfo {
        path: path.display().to_string(),
        size: metadata.len(),
        kind,
        image,
        image_status,
        archive,
        fat,
        macho_fileset,
        fileset_view,
        macho_slice_view,
        img4,
        slb2,
        orbis_pkg,
        playstation_pkg,
        playstation_sfo,
        dmg,
        encrypted_dmg,
        dyld_cache,
        dyld_view,
        hfs,
        apfs,
        iso9660,
        xdvdfs,
        xbe,
        r5900_elf,
        ps3_ppu_elf,
        ps3_spu_elf,
        pe_hybrid,
        ps_tim,
        ps_vag,
        wasm,
        dex,
        jvm,
        clr,
        ar_archive,
        relocatable,
        resource_only: (kind == ArtifactKind::Pe
            && crate::pe_resources::code_presence(path)
                == Some(crate::pe_resources::CodePresence::ResourceOnly))
        .then_some(crate::pe_resources::RESOURCE_ONLY_MESSAGE),
        pe_header,
        legacy_executable,
    })
}

/// How zword analyzes a relocatable object, read from its header.
fn relocatable_note(path: &Path, kind: ArtifactKind) -> Result<Option<RelocatableNote>> {
    if !matches!(kind, ArtifactKind::Elf | ArtifactKind::CoffObject) {
        return Ok(None);
    }
    let mut file = File::open(path)?;
    let length = file.metadata()?.len();
    let mut head = [0_u8; 64];
    let read = file.read(&mut head)?;
    let head = &head[..read];
    let laid_out = |format: &str, architecture: &str| RelocatableNote {
        status: "laid_out_on_analysis",
        architecture: architecture.to_owned(),
        message: format!(
            "{format}: its sections have no addresses until it is linked. When it is analyzed \
             from a store (sweep-prepare, decompile, the MCP tools), zword lays it out at \
             synthetic addresses, applies its relocations and analyzes the laid-out image; \
             each analysis reports what the layout synthesized"
        ),
    };
    if kind == ArtifactKind::Elf {
        if let Some(architecture) = crate::elf_rel::relocatable_architecture(head) {
            return Ok(Some(laid_out(
                "relocatable ELF object (ET_REL)",
                architecture,
            )));
        }
        return Ok(
            crate::elf_rel::unsupported_reason(head).map(|message| RelocatableNote {
                status: "unsupported",
                architecture: String::new(),
                message,
            }),
        );
    }
    let Some(coff) = crate::coff_obj::probe(head, length) else {
        return Ok(None);
    };
    let machine = match coff {
        crate::coff_obj::CoffKind::Object { machine, .. }
        | crate::coff_obj::CoffKind::Import { machine } => crate::coff_obj::machine_name(machine),
    };
    Ok(Some(match crate::coff_obj::unsupported_reason(coff) {
        None => laid_out("COFF object", &machine),
        Some(message) => RelocatableNote {
            status: "unsupported",
            architecture: machine,
            message,
        },
    }))
}

/// Whether an error is an operating-system I/O failure, as opposed to a
/// malformed or truncated input. A short read is a property of the input.
fn is_io_failure(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.downcast_ref::<io::Error>().is_some_and(|error| {
            !matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::InvalidData
                    | io::ErrorKind::InvalidInput
                    | io::ErrorKind::Unsupported
            )
        })
    })
}

/// Read a bounded standalone DEX into the parser's address space.
pub fn open_dex_bytes(path: &Path) -> io::Result<Vec<u8>> {
    read_bounded(path, MAX_DEX_BYTES, DEX_INPUT_LIMIT)
}

pub fn read_jvm_method(
    path: &Path,
    method_index: usize,
    offset: usize,
    limit: usize,
) -> Result<JvmReport<JvmInstructionPage>> {
    jvm_report(path, |bytes| {
        jvm::method_jvm(bytes, method_index, offset, limit)
    })
}

pub fn read_cil_instructions(
    path: &Path,
    token: u32,
    offset: usize,
    limit: usize,
) -> Result<ClrReport<ClrInstructionPage>> {
    clr_report(
        path,
        |bytes| clr::instructions(bytes, token, offset, limit),
        |page| page.status,
    )
}

pub fn read_cil_control_flow(
    path: &Path,
    token: u32,
    offset: usize,
    limit: usize,
) -> Result<ClrReport<ClrControlFlowPage>> {
    clr_report(
        path,
        |bytes| clr::control_flow(bytes, token, offset, limit),
        |page| page.status,
    )
}

fn clr_report<T>(
    path: &Path,
    inspect: impl FnOnce(&[u8]) -> Result<T>,
    status: impl FnOnce(&T) -> &'static str,
) -> Result<ClrReport<T>> {
    let bytes = match read_bounded(path, MAX_CLR_BYTES, CLR_INPUT_LIMIT) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::Unsupported => {
            return Ok(ClrReport {
                status: "unsupported",
                page: None,
                message: Some(error.to_string()),
            });
        }
        Err(error) => return Err(error.into()),
    };
    Ok(match inspect(&bytes) {
        Ok(page) => ClrReport {
            status: status(&page),
            page: Some(page),
            message: None,
        },
        Err(error) => ClrReport {
            status: clr::error_status(&error),
            page: None,
            message: Some(format!("{error:#}")),
        },
    })
}

fn jvm_report<T>(
    path: &Path,
    inspect: impl FnOnce(&[u8]) -> std::result::Result<T, JvmError>,
) -> Result<JvmReport<T>> {
    let result = match read_bounded(path, MAX_CLASS_BYTES, CLASS_INPUT_LIMIT) {
        Ok(bytes) => inspect(&bytes),
        Err(error) if error.kind() == io::ErrorKind::Unsupported => {
            Err(JvmError::Unsupported(CLASS_INPUT_LIMIT.to_owned()))
        }
        Err(error) => return Err(error.into()),
    };
    Ok(match result {
        Ok(data) => JvmReport {
            status: "partial",
            data: Some(data),
            message: None,
        },
        Err(error) => JvmReport {
            status: if matches!(error, JvmError::Unsupported(_)) {
                "unsupported"
            } else {
                "failed"
            },
            data: None,
            message: Some(error.to_string()),
        },
    })
}

fn read_bounded(path: &Path, maximum: u64, message: &'static str) -> io::Result<Vec<u8>> {
    let file = File::open(path)?;
    if file.metadata()?.len() > maximum {
        return Err(io::Error::new(io::ErrorKind::Unsupported, message));
    }
    let mut bytes = Vec::new();
    file.take(maximum + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > maximum {
        return Err(io::Error::new(io::ErrorKind::Unsupported, message));
    }
    Ok(bytes)
}

fn open_hfs_volume(path: &Path) -> Result<(File, HfsVolume)> {
    let mut file = File::open(path)?;
    let length = file.metadata()?.len();
    let volume = hfs::probe(&mut file, 0, length)?.ok_or_else(|| {
        io::Error::new(io::ErrorKind::Unsupported, "input has no HFS volume header")
    })?;
    Ok((file, volume))
}

pub fn inspect_hfs_catalog(
    path: &Path,
    cursor: Option<HfsCursor>,
    limit: usize,
) -> Result<HfsPage> {
    let (mut file, volume) = open_hfs_volume(path)?;
    Ok(hfs::inventory(&mut file, &volume, cursor, limit)?)
}

/// Copy the selected catalog data fork into an immutable content-addressed file.
pub fn materialize_hfs_file(
    path: &Path,
    locator: HfsCursor,
    output_dir: &Path,
    max_bytes: u64,
) -> Result<MaterializedHfsFile> {
    if !(1..=MAX_MATERIALIZED_BYTES).contains(&max_bytes) {
        bail!("materialization limit must be between 1 and {MAX_MATERIALIZED_BYTES} bytes");
    }
    let (mut file, volume) = open_hfs_volume(path)?;
    let (path, size, sha256, ()) = persist_generated(output_dir, max_bytes, |output| {
        let copied = hfs::copy_data_fork(&mut file, &volume, locator, output, max_bytes)?;
        if copied != output.size {
            bail!("HFS data fork size differs from its declared length");
        }
        Ok(())
    })?;
    Ok(MaterializedHfsFile {
        kind: kind(&path)?,
        path,
        size,
        sha256,
        locator,
    })
}

/// Stream the selected APFS data fork into the content-addressed output directory.
pub fn materialize_apfs_file(
    path: &Path,
    volume_oid: u64,
    inode: u64,
    output_dir: &Path,
    max_bytes: u64,
) -> Result<(ApfsFileReport, Option<MaterializedApfsFile>)> {
    let mut file = File::open(path)?;
    let generated = persist_generated(output_dir, max_bytes, |output| {
        let report = apfs::extract_file(&mut file, volume_oid, inode, max_bytes, output)?;
        if report.status != ApfsStatus::Complete {
            return Err(ApfsFileUnavailable(report).into());
        }
        if report.file_bytes != Some(output.size) {
            bail!("APFS data fork size differs from its declared length");
        }
        Ok(report)
    });
    let (path, size, sha256, report) = match generated {
        Ok(record) => record,
        Err(error) => match error.downcast::<ApfsFileUnavailable>() {
            Ok(unavailable) => return Ok((unavailable.0, None)),
            Err(error) => return Err(error),
        },
    };
    let kind = kind(&path)?;
    Ok((
        report,
        Some(MaterializedApfsFile {
            path,
            size,
            sha256,
            kind,
        }),
    ))
}

/// Stream the exact IM4P octet-string bytes. The wrapper defines the source range.
pub fn materialize_img4_payload(
    path: &Path,
    output_dir: &Path,
    max_bytes: u64,
) -> Result<MaterializedImg4Payload> {
    if !(1..=MAX_MATERIALIZED_BYTES).contains(&max_bytes) {
        bail!("materialization limit must be between 1 and {MAX_MATERIALIZED_BYTES} bytes");
    }
    let mut file = File::open(path)?;
    let size = file.metadata()?.len();
    let payload = img4::inspect_range(&mut file, 0, size, 0)?.payload;
    if payload.length > max_bytes {
        bail!("Image4 payload exceeds the configured byte limit");
    }
    file.seek(SeekFrom::Start(payload.offset))?;
    let (path, size, sha256) =
        persist_stream(&mut file.take(payload.length), output_dir, payload.length)?;
    Ok(MaterializedImg4Payload {
        offset: payload.offset,
        kind: kind(&path)?,
        path,
        size,
        sha256,
    })
}

/// Read the observed file and channel numbers in an encoded CD-XA stream.
pub fn inspect_xa_audio(path: &Path) -> Result<crate::xa_audio::Catalog> {
    Ok(crate::xa_audio::inspect(&mut io::BufReader::new(
        File::open(path)?,
    ))?)
}

/// Decode one selected channel of a supported XA stream to a PCM WAV child.
pub fn decode_xa_audio(
    path: &Path,
    file_number: u8,
    channel: u8,
    output_dir: &Path,
    max_bytes: u64,
) -> Result<MaterializedXaAudio> {
    ensure!(
        (1..=MAX_MATERIALIZED_BYTES).contains(&max_bytes),
        "materialization limit must be between 1 and {MAX_MATERIALIZED_BYTES} bytes"
    );
    let mut source = io::BufReader::new(File::open(path)?);
    let plan = crate::xa_audio::plan(&mut source, file_number, channel)?;
    let expected_size = plan.wav_bytes();
    ensure!(
        expected_size <= max_bytes,
        "PCM WAV exceeds the configured byte limit"
    );
    let (path, size, sha256, decoded) = persist_generated(output_dir, expected_size, |output| {
        let decoded = crate::xa_audio::decode_wav(&mut source, &plan, output)?;
        ensure!(
            output.size == expected_size,
            "PCM WAV differs from its planned length"
        );
        Ok(decoded)
    })?;
    Ok(MaterializedXaAudio {
        path,
        size,
        sha256,
        media_type: "audio/wav",
        decoded,
    })
}

/// Expand a supported plaintext IM4P stream into a content-addressed child.
pub fn decode_img4_payload(
    path: &Path,
    output_dir: &Path,
    max_bytes: u64,
) -> Result<MaterializedDecodedImg4Payload> {
    if !(1..=MAX_MATERIALIZED_BYTES).contains(&max_bytes) {
        bail!("materialization limit must be between 1 and {MAX_MATERIALIZED_BYTES} bytes");
    }
    let mut source = File::open(path)?;
    let length = source.metadata()?.len();
    let (path, size, sha256, decoded) =
        persist_generated(
            output_dir,
            max_bytes,
            |output| match img4_decode::decode_range(&mut source, 0, length, max_bytes, output)? {
                DecodeOutcome::Decoded(decoded) => {
                    if output.size != decoded.expanded_length {
                        bail!("expanded Image4 payload differs from its recorded length");
                    }
                    Ok(decoded)
                }
                DecodeOutcome::Unsupported { reason } => {
                    Err(io::Error::new(io::ErrorKind::Unsupported, reason).into())
                }
            },
        )?;
    Ok(MaterializedDecodedImg4Payload {
        kind: kind(&path)?,
        path,
        size,
        sha256,
        decoded,
    })
}

/// Check a Mach-O's universal table without opening a thin image.
pub(crate) fn is_universal_macho(path: &Path) -> Result<bool> {
    match inspect_fat_macho(&mut File::open(path)?, 0, 0) {
        Ok(fat) => Ok(fat.is_some()),
        Err(error) if is_io_failure(&error) => Err(error),
        Err(_) => Ok(false),
    }
}

fn inspect_fat_macho(file: &mut File, page_offset: usize, limit: usize) -> Result<Option<FatInfo>> {
    parse_fat_macho(file, page_offset, limit, false)
}

/// Select one slice only after checking that every declared range is disjoint.
pub(crate) fn read_macho_slice(file: &mut File, index: usize) -> Result<FatSlice> {
    parse_fat_macho(file, index, 1, true)?
        .context("file is not a fat Mach-O image")?
        .slices
        .into_iter()
        .next()
        .context("slice index out of range")
}

fn parse_fat_macho(
    file: &mut File,
    page_offset: usize,
    limit: usize,
    validate_layout: bool,
) -> Result<Option<FatInfo>> {
    file.seek(SeekFrom::Start(0))?;
    let length = file.metadata()?.len();
    let mut header = [0_u8; 8];
    file.read_exact(&mut header)?;
    let (little, wide) = match &header[..4] {
        b"\xca\xfe\xba\xbe" => (false, false),
        b"\xbe\xba\xfe\xca" => (true, false),
        b"\xca\xfe\xba\xbf" => (false, true),
        b"\xbf\xba\xfe\xca" => (true, true),
        _ => return Ok(None),
    };
    let count = read_u32(&header[4..8], little) as usize;
    if count > 4096 {
        bail!("Mach-O fat header has too many slices");
    }
    let stride = if wide { 32_u64 } else { 20_u64 };
    let table_end = 8_u64
        .checked_add(stride * count as u64)
        .context("Mach-O fat table overflow")?;
    if table_end > length {
        bail!("Mach-O fat table extends beyond the file");
    }
    let end = page_offset.saturating_add(limit).min(count);
    let mut slices = Vec::with_capacity(end.saturating_sub(page_offset));
    let mut ranges = Vec::with_capacity(if validate_layout { count } else { 0 });
    let mut record = [0_u8; 32];
    for index in 0..count {
        file.read_exact(&mut record[..stride as usize])?;
        let offset = if wide {
            read_u64(&record[8..16], little)
        } else {
            read_u32(&record[8..12], little) as u64
        };
        let size = if wide {
            read_u64(&record[16..24], little)
        } else {
            read_u32(&record[12..16], little) as u64
        };
        let slice_end = offset
            .checked_add(size)
            .filter(|&end| end <= length)
            .with_context(|| format!("Mach-O fat slice {index} extends beyond the file"))?;
        if validate_layout {
            ensure!(size != 0, "Mach-O fat slice {index} is empty");
            ensure!(
                offset >= table_end,
                "Mach-O fat slice {index} overlaps its table"
            );
            let align_offset = if wide { 24 } else { 16 };
            let align = read_u32(&record[align_offset..align_offset + 4], little);
            ensure!(
                1_u64
                    .checked_shl(align)
                    .is_some_and(|alignment| offset % alignment == 0),
                "Mach-O fat slice {index} has invalid alignment"
            );
            ensure!(
                !wide || read_u32(&record[28..32], little) == 0,
                "Mach-O fat slice {index} has a nonzero reserved field"
            );
            ranges.push((offset, slice_end, index));
        }
        if !(page_offset..end).contains(&index) {
            continue;
        }
        slices.push(FatSlice {
            index,
            cpu_type: read_u32(&record[0..4], little),
            cpu_subtype: read_u32(&record[4..8], little),
            offset,
            size,
        });
    }
    ranges.sort_unstable();
    for pair in ranges.windows(2) {
        let (_, previous_end, previous_index) = pair[0];
        let (next_start, _, next_index) = pair[1];
        ensure!(
            previous_end <= next_start,
            "Mach-O fat slices {previous_index} and {next_index} overlap"
        );
    }
    Ok(Some(FatInfo {
        total_slices: count,
        offset: page_offset,
        slices,
        has_more: end < count,
        next_offset: (limit != 0 && end < count).then_some(end),
    }))
}

fn read_u32(bytes: &[u8], little: bool) -> u32 {
    let raw: [u8; 4] = bytes.try_into().expect("fixed-size field");
    if little {
        u32::from_le_bytes(raw)
    } else {
        u32::from_be_bytes(raw)
    }
}

fn read_u64(bytes: &[u8], little: bool) -> u64 {
    let raw: [u8; 8] = bytes.try_into().expect("fixed-size field");
    if little {
        u64::from_le_bytes(raw)
    } else {
        u64::from_be_bytes(raw)
    }
}

/// Stream one ZIP member into a content-addressed file without trusting member paths.
/// Select a child of an archive, disc image, or visible PS4 CNT package.
pub fn materialize_entry(
    archive_path: &Path,
    index: usize,
    output_dir: &Path,
    max_bytes: u64,
) -> Result<MaterializedEntry> {
    if max_bytes == 0 {
        bail!("max_bytes must be positive");
    }
    if max_bytes > MAX_MATERIALIZED_BYTES {
        bail!("materialization limit exceeds {MAX_MATERIALIZED_BYTES} bytes");
    }
    {
        let mut magic = [0_u8; 8];
        let mut probe = File::open(archive_path)?;
        if probe.read(&mut magic)? == 8 && crate::ar_archive::has_magic(&magic) {
            return materialize_ar_member(archive_path, index, output_dir, max_bytes);
        }
        let file_len = probe.metadata()?.len();
        if magic.starts_with(orbis_pkg::MAGIC) {
            return materialize_orbis_pkg_member(
                archive_path,
                probe,
                file_len,
                index,
                output_dir,
                max_bytes,
            );
        }
        if magic.starts_with(playstation_pkg::MAGIC) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "PlayStation PKG payload materialization is unsupported. Use inspect for its outer metadata",
            )
            .into());
        }
        if magic.starts_with(playstation_sfo::MAGIC) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "PlayStation SFO has no materializable members. Use inspect to read its metadata entries",
            )
            .into());
        }
        if !has_zip_magic(&magic) {
            probe.seek(SeekFrom::Start(0))?;
            match classify(&mut probe, file_len)?.1 {
                Some(DiscLayout::Iso9660(layout)) => {
                    return materialize_disc_member(
                        archive_path,
                        probe,
                        file_len,
                        layout,
                        index,
                        output_dir,
                        max_bytes,
                    );
                }
                Some(DiscLayout::Xdvdfs(layout)) => {
                    return materialize_xdvdfs_member(
                        archive_path,
                        probe,
                        file_len,
                        layout,
                        index,
                        output_dir,
                        max_bytes,
                    );
                }
                None => {}
            }
        }
    }
    let mut file = File::open(archive_path)?;
    let entry = {
        let mut archive =
            ZipIterable::try_new(&mut file, ZipConfig::default())?.enforce_header_consistency(true);
        if index >= archive.len() {
            bail!("ZIP entry index out of range");
        }
        let mut selected = None;
        for candidate in archive.files()?.take(index + 1) {
            selected = Some(candidate?);
        }
        selected.context("ZIP entry index out of range")?
    };
    if entry.is_dir() {
        bail!("ZIP entry {index} is a directory");
    }
    if entry.size() > max_bytes {
        bail!("ZIP entry exceeds the configured byte limit");
    }
    let entry_name = entry.name()?.into_owned();
    if entry_name.len() > MAX_MEMBER_PATH_BYTES {
        bail!("ZIP member path exceeds {MAX_MEMBER_PATH_BYTES} bytes");
    }
    let expected_size = entry.size();
    let headers = zip_member_headers(&entry);
    let mut entry = entry.with_reader(&mut file, ZipReadOptions::default())?;
    let source = ZipMemberSource {
        headers,
        stored_offset: entry
            .data_start()
            .context("ZIP member has no verified data offset")?,
        stored_size: entry.compressed_size(),
    };
    let (final_path, size, sha256) = persist_stream(&mut entry, output_dir, expected_size)?;
    Ok(MaterializedEntry {
        archive: archive_path.display().to_string(),
        entry_index: index,
        entry_name,
        path: final_path.display().to_string(),
        size,
        sha256,
        kind: kind(&final_path)?,
        source: Some(source),
        ar_member: None,
        disc_member: None,
        xdvdfs_member: None,
        orbis_pkg_member: None,
    })
}

pub use materialize_entry as materialize_zip_entry;

fn materialize_orbis_pkg_member(
    archive_path: &Path,
    mut file: File,
    file_len: u64,
    index: usize,
    output_dir: &Path,
    max_bytes: u64,
) -> Result<MaterializedEntry> {
    let page = orbis_pkg::inspect(&mut file, file_len, index, 1)?;
    if page.status == OrbisPkgStatus::Unsupported {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            page.error
                .unwrap_or_else(|| "unsupported PS4 CNT package".to_owned()),
        )
        .into());
    }
    ensure!(
        page.status != OrbisPkgStatus::Failed,
        "{}",
        page.error.as_deref().unwrap_or("invalid PS4 CNT table"),
    );
    let entry = page
        .entries
        .into_iter()
        .next()
        .context("PS4 CNT entry index out of range")?;
    if !entry.materializable {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "PS4 CNT entry has no supported visible metadata source",
        )
        .into());
    }
    ensure!(
        entry.size <= max_bytes,
        "PS4 CNT entry exceeds the configured byte limit"
    );
    let entry_name = entry
        .name
        .as_ref()
        .context("missing PS4 CNT entry name")?
        .value
        .clone();
    file.seek(SeekFrom::Start(entry.offset))?;
    let (path, size, sha256) = persist_stream(&mut file.take(entry.size), output_dir, entry.size)?;
    Ok(MaterializedEntry {
        archive: archive_path.display().to_string(),
        entry_index: index,
        entry_name,
        path: path.display().to_string(),
        size,
        sha256,
        kind: kind(&path)?,
        source: None,
        ar_member: None,
        disc_member: None,
        xdvdfs_member: None,
        orbis_pkg_member: Some(entry),
    })
}

/// Copy one member of an `ar` static archive or import library out.
fn materialize_ar_member(
    archive_path: &Path,
    index: usize,
    output_dir: &Path,
    max_bytes: u64,
) -> Result<MaterializedEntry> {
    let mut file = File::open(archive_path)?;
    let member = crate::ar_archive::member(&mut file, index)?;
    if member.size > max_bytes {
        bail!("archive member exceeds the configured byte limit");
    }
    file.seek(SeekFrom::Start(member.data_offset))?;
    let mut reader = file.take(member.size);
    let (final_path, size, sha256) = persist_stream(&mut reader, output_dir, member.size)?;
    Ok(MaterializedEntry {
        archive: archive_path.display().to_string(),
        entry_index: index,
        entry_name: member.name.clone(),
        path: final_path.display().to_string(),
        size,
        sha256,
        kind: kind(&final_path)?,
        source: None,
        ar_member: Some(member),
        disc_member: None,
        xdvdfs_member: None,
        orbis_pkg_member: None,
    })
}

fn materialize_disc_member(
    image: &Path,
    mut file: File,
    file_len: u64,
    layout: Layout,
    index: usize,
    output_dir: &Path,
    max_bytes: u64,
) -> Result<MaterializedEntry> {
    let entry = iso9660::locate(&mut file, file_len, layout, index)?;
    if entry.is_directory || entry.status == DiscStatus::Unsupported {
        let reason = entry
            .reason
            .as_deref()
            .unwrap_or("ISO 9660 entry is a directory");
        return Err(io::Error::new(io::ErrorKind::Unsupported, reason.to_owned()).into());
    }
    let output_size = entry.materialized_size();
    ensure!(
        output_size <= max_bytes,
        "ISO 9660 entry exceeds the configured byte limit"
    );
    let (path, size, sha256, ()) = persist_generated(output_dir, output_size, |output| {
        let copied = iso9660::copy_entry(&mut file, file_len, layout, &entry, output)?;
        ensure!(
            copied == output_size,
            "ISO 9660 extraction differs from its planned size"
        );
        Ok(())
    })?;
    Ok(MaterializedEntry {
        archive: image.display().to_string(),
        entry_index: index,
        entry_name: entry.path.clone(),
        path: path.display().to_string(),
        size,
        sha256,
        kind: kind(&path)?,
        source: None,
        ar_member: None,
        disc_member: Some(DiscMemberSource {
            layout,
            sector_size: layout.sector_size(),
            sector_data_offset: entry.materialized_sector_data_offset(layout),
            entry,
        }),
        xdvdfs_member: None,
        orbis_pkg_member: None,
    })
}

fn materialize_xdvdfs_member(
    image: &Path,
    mut file: File,
    file_len: u64,
    layout: xdvdfs::Layout,
    index: usize,
    output_dir: &Path,
    max_bytes: u64,
) -> Result<MaterializedEntry> {
    let entry = xdvdfs::locate(&mut file, file_len, layout, index)?;
    if entry.is_directory || entry.status == xdvdfs::DiscStatus::Unsupported {
        let reason = entry
            .reason
            .as_deref()
            .unwrap_or("XDVDFS entry is a directory");
        return Err(io::Error::new(io::ErrorKind::Unsupported, reason.to_owned()).into());
    }
    ensure!(
        entry.size <= max_bytes,
        "XDVDFS entry exceeds the configured byte limit"
    );
    let (path, size, sha256, ()) = persist_generated(output_dir, entry.size, |output| {
        let copied = xdvdfs::copy_entry(&mut file, file_len, layout, &entry, output)?;
        ensure!(
            copied == entry.size,
            "XDVDFS entry ended before its declared size"
        );
        Ok(())
    })?;
    Ok(MaterializedEntry {
        archive: image.display().to_string(),
        entry_index: index,
        entry_name: entry.path.clone(),
        path: path.display().to_string(),
        size,
        sha256,
        kind: kind(&path)?,
        source: None,
        ar_member: None,
        disc_member: None,
        xdvdfs_member: Some(XdvdfsMemberSource {
            layout,
            sector_size: layout.sector_size(),
            entry,
        }),
        orbis_pkg_member: None,
    })
}

/// Stream one architecture slice out of a universal Mach-O image.
pub fn materialize_macho_slice(
    path: &Path,
    index: usize,
    output_dir: &Path,
    max_bytes: u64,
) -> Result<MaterializedSlice> {
    if max_bytes == 0 || max_bytes > MAX_MATERIALIZED_BYTES {
        bail!("materialization limit must be between 1 and {MAX_MATERIALIZED_BYTES} bytes");
    }
    let mut file = File::open(path)?;
    let fat = inspect_fat_macho(&mut file, index, 1)?.context("file is not a fat Mach-O image")?;
    let slice = fat
        .slices
        .into_iter()
        .find(|slice| slice.index == index)
        .context("slice index out of range")?;
    if slice.size > max_bytes {
        bail!("Mach-O slice exceeds the configured byte limit");
    }
    file.seek(SeekFrom::Start(slice.offset))?;
    let mut reader = file.take(slice.size);
    let (final_path, size, sha256) = persist_stream(&mut reader, output_dir, slice.size)?;
    Ok(MaterializedSlice {
        container: path.display().to_string(),
        slice_index: index,
        path: final_path.display().to_string(),
        size,
        sha256,
        kind: kind(&final_path)?,
        source_offset: slice.offset,
    })
}

/// Decode one UDIF block map into a content-addressed child, publishing only
/// after its entire extent has been decoded and hashed.
pub fn materialize_dmg_volume(
    path: &Path,
    index: usize,
    output_dir: &Path,
    max_bytes: u64,
) -> Result<MaterializedDmgVolume> {
    if !(1..=MAX_MATERIALIZED_BYTES).contains(&max_bytes) {
        bail!("materialization limit must be between 1 and {MAX_MATERIALIZED_BYTES} bytes");
    }
    let mut file = File::open(path)?;
    let (path, size, sha256, volume) = persist_generated(output_dir, max_bytes, |output| {
        let volume = dmg::materialize_volume(&mut file, output, index, max_bytes)?;
        if volume.bytes_written != output.size {
            bail!("decoded volume size differs from its declared extent");
        }
        Ok(volume)
    })?;
    Ok(MaterializedDmgVolume {
        kind: kind(&path)?,
        path,
        size,
        sha256,
        volume,
    })
}

pub(crate) fn persist_stream(
    input: &mut impl Read,
    output_dir: &Path,
    expected_size: u64,
) -> Result<(PathBuf, u64, String)> {
    let (path, size, digest, ()) = persist_generated(output_dir, expected_size, |output| {
        let mut buffer = [0_u8; 64 * 1024];
        loop {
            let n = input.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            output.write_all(&buffer[..n])?;
        }
        if output.size != expected_size {
            bail!("artifact ended before its declared size");
        }
        Ok(())
    })?;
    Ok((path, size, digest))
}

/// Shared with the Apple platform operations (cryptex_agent) that stream children.
pub(crate) struct ArtifactWriter {
    file: File,
    digest: Sha256,
    size: u64,
    limit: u64,
}

impl Write for ArtifactWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() as u64 > self.limit - self.size {
            return Err(io::Error::other("artifact exceeds its byte limit"));
        }
        let written = self.file.write(bytes)?;
        self.digest.update(&bytes[..written]);
        self.size += written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

pub(crate) fn persist_generated<T>(
    output_dir: &Path,
    limit: u64,
    generate: impl FnOnce(&mut ArtifactWriter) -> Result<T>,
) -> Result<(PathBuf, u64, String, T)> {
    #[cfg(windows)]
    let (original_output_dir, _original_output_guard) =
        crate::windows_path_trust::windows_profile::preflight_output_directory(output_dir)
            .with_context(|| {
                format!(
                    "generated output directory {} is not trusted; choose an owner-only directory under LOCALAPPDATA on a fixed local ACL volume",
                    output_dir.display()
                )
            })?;
    #[cfg(windows)]
    let output_dir = original_output_dir.as_path();
    let output_dir = prepare_generated_directory(output_dir)?;
    #[cfg(target_os = "macos")]
    let output_guard = crate::macos_path_trust::admit_open_path(
        &output_dir,
        crate::macos_path_trust::ObjectKind::ContainerForConfidentialFile,
    )
    .with_context(|| untrusted_generated_directory(&output_dir))?;
    #[cfg(windows)]
    let output_pin =
        crate::windows_path_trust::windows_profile::OutputDirectoryPin::new(&output_dir)
            .context("generated output directory is not trusted; choose an owner-only directory under LOCALAPPDATA")?;
    #[cfg(windows)]
    let output_dir = output_pin.path().to_path_buf();
    let temporary_dir = prepare_generated_temporary_directory(&output_dir)?;
    #[cfg(target_os = "macos")]
    let temporary_guard = crate::macos_path_trust::admit_open_path(
        &temporary_dir,
        crate::macos_path_trust::ObjectKind::ContainerForConfidentialFile,
    )
    .context("generated temporary directory is not trusted; choose an owner-only output directory")?;
    #[cfg(windows)]
    let temporary_pin =
        crate::windows_path_trust::windows_profile::OutputDirectoryPin::new(&temporary_dir)
            .context("generated temporary directory is not trusted; choose an owner-only output directory under LOCALAPPDATA")?;
    #[cfg(windows)]
    let temporary_dir = temporary_pin.path().to_path_buf();
    let admission = generated_admission_lock(&temporary_dir)?;
    cleanup_abandoned_generated(&temporary_dir)?;
    #[cfg(unix)]
    let directory_identity = {
        use std::os::unix::fs::MetadataExt;
        let metadata = fs::symlink_metadata(&output_dir)?;
        (metadata.dev(), metadata.ino())
    };
    let temporary = generated_temporary_path(&temporary_dir);
    #[cfg(windows)]
    let file =
        crate::windows_path_trust::windows_profile::create_private_generated_file(&temporary)?;
    #[cfg(not(windows))]
    let file = crate::store::private_file_options()
        .read(true)
        .open(&temporary)?;
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        if let Err(error) = crate::macos_path_trust::admit_fd(
            file.as_raw_fd(),
            crate::macos_path_trust::ObjectKind::ConfidentialFile,
        ) {
            drop(file);
            let _ = fs::remove_file(&temporary);
            return Err(error.into());
        }
    }
    if let Err(error) = file.lock() {
        drop(file);
        let _ = fs::remove_file(&temporary);
        return Err(error.into());
    }
    drop(admission);
    let mut output = ArtifactWriter {
        file,
        digest: Sha256::new(),
        size: 0,
        limit,
    };
    let result = generate(&mut output).and_then(|value| {
        output.file.sync_all()?;
        Ok(value)
    });
    let ArtifactWriter {
        file, digest, size, ..
    } = output;
    let generated = match result {
        Ok(value) => value,
        Err(error) => {
            drop(file);
            let _ = fs::remove_file(&temporary);
            return Err(error);
        }
    };
    let sha256 = format!("{:x}", digest.finalize());
    let final_path = output_dir.join(&sha256);
    // A hard link publishes a fully written blob without replacing an existing
    // name, including when another process publishes this digest concurrently.
    let publish = (|| -> Result<()> {
        #[cfg(target_os = "macos")]
        {
            use std::os::fd::AsRawFd;
            use std::os::unix::fs::MetadataExt;
            for (guard, path) in [
                (&output_guard, &output_dir),
                (&temporary_guard, &temporary_dir),
            ] {
                let opened = guard.metadata()?;
                let named = fs::symlink_metadata(path)?;
                ensure!(
                    named.is_dir()
                        && !named.file_type().is_symlink()
                        && (named.dev(), named.ino()) == (opened.dev(), opened.ino()),
                    "generated directory changed before publication"
                );
                crate::macos_path_trust::admit_fd(
                    guard.as_raw_fd(),
                    crate::macos_path_trust::ObjectKind::ContainerForConfidentialFile,
                )?;
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let metadata = fs::symlink_metadata(&output_dir)?;
            ensure!(
                metadata.is_dir()
                    && !metadata.file_type().is_symlink()
                    && (metadata.dev(), metadata.ino()) == directory_identity,
                "generated output directory changed before publication"
            );
        }
        #[cfg(windows)]
        {
            output_pin.verify()?;
            temporary_pin.verify()?;
            crate::windows_path_trust::windows_profile::verify_private_file(&file)?;
        }
        match fs::hard_link(&temporary, &final_path) {
            Ok(()) => verify_published_inode(&file, &final_path, size, &sha256),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                verify_materialized_after_publish(&final_path, size, &sha256)
            }
            Err(error) => Err(error).context("publishing materialized artifact"),
        }
    })();
    drop(file);
    let cleanup = match fs::remove_file(&temporary) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    };
    publish?;
    cleanup?;
    Ok((final_path, size, sha256, generated))
}

/// The context of a macOS refusal, worded like the Windows one so callers
/// can tell an untrusted output directory from other I/O errors.
#[cfg(target_os = "macos")]
fn untrusted_generated_directory(path: &Path) -> String {
    format!(
        "generated output directory {} is not trusted; choose an owner-only directory",
        path.display()
    )
}

fn prepare_generated_directory(path: &Path) -> Result<PathBuf> {
    #[cfg(target_os = "macos")]
    crate::macos_path_trust::admit_original_path(
        path,
        crate::macos_path_trust::ObjectKind::ContainerForConfidentialFile,
        true,
    )
    .with_context(|| untrusted_generated_directory(path))?;
    crate::store::private_directory_builder(true).create(path)?;
    #[cfg(target_os = "macos")]
    crate::macos_path_trust::admit_original_path(
        path,
        crate::macos_path_trust::ObjectKind::ContainerForConfidentialFile,
        false,
    )
    .with_context(|| untrusted_generated_directory(path))?;
    let resolved = fs::canonicalize(path)?;
    #[cfg(unix)]
    validate_generated_directory(&resolved)?;
    Ok(resolved)
}

fn prepare_generated_temporary_directory(output_dir: &Path) -> Result<PathBuf> {
    let path = output_dir.join(GENERATED_TEMP_DIRECTORY);
    match crate::store::private_directory_builder(false).create(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    let metadata = fs::symlink_metadata(&path)?;
    ensure!(
        metadata.is_dir() && !crate::store::is_redirect(&metadata),
        "generated temporary directory is redirected or not a directory"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        ensure!(
            metadata.uid() == generated_euid() && metadata.permissions().mode() & 0o077 == 0,
            "generated temporary directory is not owner-only"
        );
    }
    #[cfg(target_os = "macos")]
    let _ = crate::macos_path_trust::admit_open_path(
        &path,
        crate::macos_path_trust::ObjectKind::ContainerForConfidentialFile,
    )?;
    Ok(path)
}

fn generated_temporary_path(directory: &Path) -> PathBuf {
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    directory.join(format!(
        "entry-v2-{}-{counter}-{nanos}.tmp",
        std::process::id()
    ))
}

fn managed_generated_name(name: &str) -> bool {
    let Some(body) = name
        .strip_prefix("entry-v2-")
        .and_then(|name| name.strip_suffix(".tmp"))
    else {
        return false;
    };
    let mut fields = body.split('-');
    fields.clone().count() == 3
        && fields.all(|field| !field.is_empty() && field.bytes().all(|byte| byte.is_ascii_digit()))
}

fn open_generated_for_cleanup(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000);
    }
    options.open(path)
}

fn retry_generated_admission_open(error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        io::ErrorKind::AlreadyExists | io::ErrorKind::NotFound
    ) {
        return true;
    }
    #[cfg(windows)]
    if matches!(error.raw_os_error(), Some(32 | 33)) {
        return true;
    }
    false
}

fn generated_admission_lock(directory: &Path) -> Result<File> {
    let path = directory.join(".generated-admission.lock");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let file = loop {
        #[cfg(windows)]
        let created =
            crate::windows_path_trust::windows_profile::create_private_generated_file(&path);
        #[cfg(not(windows))]
        let created = crate::store::private_file_options()
            .open(&path)
            .map_err(anyhow::Error::from);
        match created {
            Ok(file) => break file,
            Err(error)
                if error
                    .downcast_ref::<io::Error>()
                    .is_some_and(retry_generated_admission_open) =>
            {
                match open_generated_for_cleanup(&path) {
                    Ok(file) => break file,
                    Err(error)
                        if retry_generated_admission_open(&error)
                            && std::time::Instant::now() < deadline =>
                    {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            Err(error) => return Err(error),
        }
    };
    let metadata = fs::symlink_metadata(&path)?;
    let opened = file.metadata()?;
    ensure!(
        metadata.is_file()
            && opened.is_file()
            && !crate::store::is_redirect(&metadata)
            && !crate::store::is_redirect(&opened),
        "generated admission lock is redirected or not a regular file"
    );
    #[cfg(windows)]
    crate::windows_path_trust::windows_profile::verify_private_file(&file)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        ensure!(
            metadata.dev() == opened.dev()
                && metadata.ino() == opened.ino()
                && metadata.uid() == generated_euid()
                && metadata.permissions().mode() & 0o077 == 0,
            "generated admission lock is not owner-only"
        );
    }
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(fs::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(fs::TryLockError::WouldBlock) => bail!("generated admission lock is busy"),
            Err(fs::TryLockError::Error(error)) => return Err(error.into()),
        }
    }
}

fn cleanup_abandoned_generated(directory: &Path) -> Result<()> {
    let mut entries = fs::read_dir(directory)?;
    for _ in 0..MAX_GENERATED_TEMP_ENTRIES {
        let Some(entry) = entries.next() else {
            return Ok(());
        };
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !managed_generated_name(&name) {
            continue;
        }
        let path = entry.path();
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        if !metadata.is_file() || crate::store::is_redirect(&metadata) {
            continue;
        }
        let file = match open_generated_for_cleanup(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            #[cfg(windows)]
            Err(error) if matches!(error.raw_os_error(), Some(32 | 33)) => continue,
            Err(error) => return Err(error.into()),
        };
        let opened = file.metadata()?;
        if !opened.is_file() || crate::store::is_redirect(&opened) {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.dev() != opened.dev() || metadata.ino() != opened.ino() {
                continue;
            }
        }
        match file.try_lock() {
            Ok(()) => {}
            Err(fs::TryLockError::WouldBlock) => continue,
            Err(fs::TryLockError::Error(error)) => return Err(error.into()),
        }
        #[cfg(windows)]
        drop(file);
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        #[cfg(not(windows))]
        drop(file);
    }
    ensure!(
        entries.next().is_none(),
        "generated temporary directory has too many entries; retry to finish bounded cleanup"
    );
    Ok(())
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn generated_euid() -> u32 {
    unsafe { libc::geteuid() }
}

#[cfg(unix)]
fn validate_generated_directory(path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    use std::path::Component;

    let uid = generated_euid();
    let mut current = PathBuf::new();
    let mut parent: Option<fs::Metadata> = None;
    for component in path.components() {
        match component {
            Component::RootDir | Component::Normal(_) => current.push(component.as_os_str()),
            _ => bail!("generated output directory is not a canonical absolute path"),
        }
        let metadata = fs::symlink_metadata(&current)?;
        ensure!(
            metadata.is_dir()
                && !metadata.file_type().is_symlink()
                && (metadata.uid() == uid || metadata.uid() == 0),
            "generated output directory has an untrusted ancestor"
        );
        #[cfg(target_os = "macos")]
        let _ = crate::macos_path_trust::admit_open_path(
            &current,
            crate::macos_path_trust::ObjectKind::ContainerForConfidentialFile,
        )?;
        if let Some(parent) = &parent {
            ensure!(
                parent.mode() & 0o022 == 0 || parent.mode() & 0o1000 != 0,
                "generated output directory has a writable non-sticky ancestor; use an owner-controlled Unix directory or sticky /tmp (WSL DrvFS paths need ACL-aware support)"
            );
        }
        parent = Some(metadata);
    }
    let leaf = parent.context("generated output directory is empty")?;
    ensure!(
        leaf.mode() & 0o022 == 0 || leaf.mode() & 0o1000 != 0,
        "generated output directory is writable by other users without sticky protection; use an owner-controlled Unix directory or sticky /tmp (WSL DrvFS paths need ACL-aware support)"
    );
    Ok(())
}

fn verify_published_inode(file: &File, path: &Path, size: u64, digest: &str) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        crate::macos_path_trust::admit_fd(
            file.as_raw_fd(),
            crate::macos_path_trust::ObjectKind::ConfidentialFile,
        )?;
    }
    let opened = file.metadata()?;
    let published = fs::symlink_metadata(path)?;
    ensure!(
        published.is_file(),
        "published artifact is not a regular file"
    );
    ensure!(
        opened.len() == size && published.len() == size,
        "published artifact has the wrong length"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            opened.dev() == published.dev() && opened.ino() == published.ino(),
            "published artifact is not the generated file"
        );
    }
    #[cfg(windows)]
    {
        let published_file = File::open(path)?;
        crate::windows_path_trust::windows_profile::verify_private_file(file)?;
        crate::windows_path_trust::windows_profile::verify_private_file(&published_file)?;
        ensure!(
            windows_file_id(file)? == windows_file_id(&published_file)?,
            "published artifact is not the generated file"
        );
    }
    #[cfg(not(any(unix, windows)))]
    verify_materialized(path, size, digest)?;
    #[cfg(any(unix, windows))]
    let _ = digest;
    Ok(())
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn windows_file_id(file: &File) -> Result<(u64, [u8; 16])> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ID_INFO, FileIdInfo, GetFileInformationByHandleEx,
    };

    let mut info = FILE_ID_INFO::default();
    let success = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileIdInfo,
            (&mut info as *mut FILE_ID_INFO).cast(),
            std::mem::size_of::<FILE_ID_INFO>() as u32,
        )
    };
    if success == 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok((info.VolumeSerialNumber, info.FileId.Identifier))
}

fn verify_materialized(path: &Path, size: u64, digest: &str) -> Result<()> {
    if !fs::symlink_metadata(path)?.is_file() {
        bail!("existing materialized artifact is not a regular file");
    }
    #[cfg(target_os = "macos")]
    let mut file = crate::macos_path_trust::admit_open_path(
        path,
        crate::macos_path_trust::ObjectKind::ConfidentialFile,
    )?;
    #[cfg(not(target_os = "macos"))]
    let mut file = File::open(path)?;
    #[cfg(windows)]
    crate::windows_path_trust::windows_profile::verify_private_file(&file)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let metadata = file.metadata()?;
        let mode = metadata.permissions().mode() & 0o7777;
        ensure!(
            metadata.uid() == generated_euid() && mode & 0o7177 == 0,
            "existing materialized artifact is not owner-only; choose a private output directory or restrict that file's permissions"
        );
    }
    if file.metadata()?.len() != size {
        bail!("existing materialized artifact has the wrong length");
    }
    let mut hasher = Sha256::new();
    let length = io::copy(&mut (&mut file).take(size.saturating_add(1)), &mut hasher)?;
    if length != size || format!("{:x}", hasher.finalize()) != digest {
        bail!("existing materialized artifact failed SHA-256 verification");
    }
    Ok(())
}

fn verify_materialized_after_publish(path: &Path, size: u64, digest: &str) -> Result<()> {
    #[cfg(not(windows))]
    return verify_materialized(path, size, digest);
    #[cfg(windows)]
    {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            match verify_materialized(path, size, digest) {
                Ok(()) => return Ok(()),
                Err(error)
                    if error
                        .chain()
                        .filter_map(|cause| cause.downcast_ref::<io::Error>())
                        .any(|cause| matches!(cause.raw_os_error(), Some(32 | 33)))
                        && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(error) => return Err(error),
            }
        }
    }
}

#[cfg(test)]
fn temporary_path(directory: &Path) -> PathBuf {
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    #[cfg(windows)]
    let _ = directory;
    #[cfg(windows)]
    let directory = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap());
    directory.join(format!(".zword-entry-{}-{counter}.tmp", std::process::id()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    fn generated_temp_count(directory: &Path) -> Result<usize> {
        Ok(fs::read_dir(directory)?
            .filter_map(|entry| entry.ok())
            .filter(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .is_some_and(managed_generated_name)
            })
            .count())
    }

    #[cfg(windows)]
    fn private_windows_generated_root(label: &str) -> Result<PathBuf> {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let root = PathBuf::from(std::env::var_os("LOCALAPPDATA").context("LOCALAPPDATA")?)
            .join(format!("zword-{label}-{}-{stamp}", std::process::id()));
        fs::create_dir(&root)?;
        Ok(root)
    }

    #[cfg(windows)]
    fn grant_windows_everyone(path: &Path, rights: &str) -> Result<()> {
        let output = std::process::Command::new("icacls")
            .arg(path)
            .arg("/grant")
            .arg(format!("*S-1-1-0:({rights})"))
            .output()?;
        ensure!(
            output.status.success(),
            "icacls failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn generated_files_are_private_under_umask_022() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::process::CommandExt;

        if let Some(directory) = std::env::var_os("ZWORD_ARTIFACT_MODE_TEST_DIR") {
            let directory = PathBuf::from(directory);
            let contents = b"private generated bytes";
            let (path, size, digest, ()) = persist_generated(&directory, 64, |writer| {
                writer.write_all(contents)?;
                assert_eq!(writer.file.metadata()?.permissions().mode() & 0o7777, 0o600);
                Ok(())
            })?;
            assert_eq!(size, contents.len() as u64);
            assert_eq!(path.file_name().unwrap(), digest.as_str());
            assert_eq!(fs::read(&path)?, contents);
            assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o7777, 0o600);

            fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
            let error = persist_generated(&directory, 64, |writer| {
                writer.write_all(contents)?;
                Ok(())
            })
            .err()
            .context("public existing digest was accepted")?;
            assert!(error.to_string().contains("not owner-only"));
            assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o7777, 0o644);
            assert_eq!(fs::read(&path)?, contents);

            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
            let (duplicate, _, _, ()) = persist_generated(&directory, 64, |writer| {
                writer.write_all(contents)?;
                Ok(())
            })?;
            assert_eq!(duplicate, path);
            assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o7777, 0o600);

            fs::write(&path, vec![b'X'; contents.len()])?;
            let error = persist_generated(&directory, 64, |writer| {
                writer.write_all(contents)?;
                Ok(())
            })
            .err()
            .context("corrupted existing digest was accepted")?;
            assert!(error.to_string().contains("failed SHA-256 verification"));
            assert_eq!(fs::read(&path)?, vec![b'X'; contents.len()]);
            assert_eq!(
                generated_temp_count(&directory.join(GENERATED_TEMP_DIRECTORY))?,
                0
            );
            return Ok(());
        }

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "zword-generated-mode-{}-{stamp}",
            std::process::id()
        ));
        fs::create_dir(&directory)?;
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o755))?;
        let mut child = std::process::Command::new(std::env::current_exe()?);
        child
            .arg("--exact")
            .arg("artifact::tests::generated_files_are_private_under_umask_022")
            .env("ZWORD_ARTIFACT_MODE_TEST_DIR", &directory);
        let set_umask = || {
            unsafe { libc::umask(0o022) };
            Ok(())
        };
        unsafe { child.pre_exec(set_umask) };
        let output = child.output()?;
        assert!(
            output.status.success(),
            "child test failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        fs::remove_dir_all(directory)?;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn generated_directory_rejects_unsafe_paths_and_detects_swapped_temp() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "zword-generated-trust-{}-{stamp}",
            std::process::id()
        ));
        fs::create_dir(&root)?;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755))?;
        let unsafe_dir = root.join("shared");
        fs::create_dir(&unsafe_dir)?;
        fs::set_permissions(&unsafe_dir, fs::Permissions::from_mode(0o777))?;
        let rejected = persist_generated(&unsafe_dir, 64, |writer| {
            writer.write_all(b"must not be published")?;
            Ok(())
        })
        .err()
        .context("non-sticky shared output directory was accepted")?;
        assert!(rejected.to_string().contains("writable"));
        assert_eq!(fs::read_dir(&unsafe_dir)?.count(), 0);

        let private_child = unsafe_dir.join("private");
        fs::create_dir(&private_child)?;
        fs::set_permissions(&private_child, fs::Permissions::from_mode(0o700))?;
        let rejected = persist_generated(&private_child, 64, |writer| {
            writer.write_all(b"must not be published")?;
            Ok(())
        })
        .err()
        .context("non-sticky shared ancestor was accepted")?;
        assert!(rejected.to_string().contains("writable"));
        assert_eq!(fs::read_dir(&private_child)?.count(), 0);

        fs::set_permissions(&unsafe_dir, fs::Permissions::from_mode(0o1777))?;
        let (path, _, _, ()) = persist_generated(&unsafe_dir, 64, |writer| {
            writer.write_all(b"sticky directory")?;
            Ok(())
        })?;
        assert_eq!(fs::read(&path)?, b"sticky directory");
        assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o7777, 0o600);

        let swapped = persist_generated(&private_child, 64, |writer| {
            writer.write_all(b"original bytes")?;
            let temporary = fs::read_dir(private_child.join(GENERATED_TEMP_DIRECTORY))?
                .filter_map(|entry| entry.ok())
                .map(|entry| entry.path())
                .find(|path| {
                    path.file_name()
                        .is_some_and(|name| name.to_string_lossy().starts_with("entry-v2-"))
                })
                .context("generated temporary path was not visible")?;
            fs::remove_file(&temporary)?;
            fs::write(&temporary, b"attacker bytes")?;
            Ok(())
        })
        .err()
        .context("swapped temporary was published as the generated digest")?;
        assert!(swapped.to_string().contains("not the generated file"));

        let safe = root.join("safe");
        fs::create_dir(&safe)?;
        fs::set_permissions(&safe, fs::Permissions::from_mode(0o700))?;
        let evil = unsafe_dir.join("evil");
        fs::create_dir(&evil)?;
        let alias = unsafe_dir.join("alias");
        std::os::unix::fs::symlink(&safe, &alias)?;
        fs::set_permissions(&unsafe_dir, fs::Permissions::from_mode(0o777))?;
        #[cfg(target_os = "macos")]
        {
            let refused = persist_generated(&alias, 64, |writer| {
                writer.write_all(b"must not be published")?;
                Ok(())
            })
            .err()
            .context("alias in non-sticky writable parent was accepted")?;
            assert!(refused.to_string().contains("writable"));
            assert_eq!(fs::read_dir(&safe)?.count(), 0);
            assert_eq!(fs::read_dir(&evil)?.count(), 0);

            let trusted_alias = root.join("trusted-alias");
            std::os::unix::fs::symlink(&safe, &trusted_alias)?;
            let (published, _, _, ()) = persist_generated(&trusted_alias, 64, |writer| {
                writer.write_all(b"canonical target")?;
                fs::remove_file(&trusted_alias)?;
                std::os::unix::fs::symlink(&evil, &trusted_alias)?;
                Ok(())
            })?;
            let canonical_safe = fs::canonicalize(&safe)?;
            assert_eq!(published.parent(), Some(canonical_safe.as_path()));
            assert_eq!(fs::read(&published)?, b"canonical target");
            assert_eq!(fs::read_dir(&evil)?.count(), 0);
        }
        #[cfg(not(target_os = "macos"))]
        {
            let (published, _, _, ()) = persist_generated(&alias, 64, |writer| {
                writer.write_all(b"canonical target")?;
                fs::remove_file(&alias)?;
                std::os::unix::fs::symlink(&evil, &alias)?;
                Ok(())
            })?;
            assert!(published.starts_with(&safe));
            assert_eq!(fs::read(&published)?, b"canonical target");
            assert_eq!(fs::read_dir(&evil)?.count(), 0);
        }
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn generated_temporary_files_recover_after_sigkill() -> Result<()> {
        use std::time::{Duration, Instant};

        if let Some(directory) = std::env::var_os("ZWORD_GENERATED_KILL_TEST_DIR") {
            let directory = PathBuf::from(directory);
            let _ = persist_generated(&directory, 1 << 20, |writer| -> Result<()> {
                writer.write_all(&vec![0x5a; 1 << 20])?;
                fs::write(directory.join("ready"), b"ready")?;
                loop {
                    std::thread::sleep(Duration::from_secs(1));
                }
            });
            unreachable!();
        }

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "zword-generated-kill-{}-{stamp}",
            std::process::id()
        ));
        fs::create_dir(&directory)?;
        let mut child = std::process::Command::new(std::env::current_exe()?)
            .arg("--exact")
            .arg("artifact::tests::generated_temporary_files_recover_after_sigkill")
            .env("ZWORD_GENERATED_KILL_TEST_DIR", &directory)
            .spawn()?;
        let deadline = Instant::now() + Duration::from_secs(5);
        while !directory.join("ready").exists() {
            if let Some(status) = child.try_wait()? {
                bail!("materialization child exited before its temporary write: {status}");
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                bail!("materialization child did not reach its temporary write");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        child.kill()?;
        assert!(!child.wait()?.success());
        let temporary_dir = directory.join(GENERATED_TEMP_DIRECTORY);
        assert_eq!(generated_temp_count(&temporary_dir)?, 1);

        let legacy = directory.join(".zword-entry-999-0.tmp");
        fs::write(&legacy, b"legacy")?;
        let (published, _, _, ()) = persist_generated(&directory, 64, |writer| {
            writer.write_all(b"after crash")?;
            Ok(())
        })?;
        assert_eq!(fs::read(&published)?, b"after crash");
        assert_eq!(generated_temp_count(&temporary_dir)?, 0);
        assert_eq!(fs::read(&legacy)?, b"legacy");

        let active = generated_temporary_path(&temporary_dir);
        let mut active_file = crate::store::private_file_options().open(&active)?;
        active_file.lock()?;
        active_file.write_all(b"active")?;
        let _ = persist_generated(&directory, 64, |writer| {
            writer.write_all(b"another child")?;
            Ok(())
        })?;
        assert_eq!(fs::metadata(&active)?.len(), 6);
        drop(active_file);
        let _ = persist_generated(&directory, 64, |writer| {
            writer.write_all(b"final child")?;
            Ok(())
        })?;
        assert!(!active.exists());

        fs::remove_dir_all(directory)?;
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn generated_file_id_binds_hard_link_to_held_file() -> Result<()> {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "zword-generated-file-id-{}-{stamp}",
            std::process::id()
        ));
        fs::create_dir(&directory)?;
        let original = directory.join("original");
        let linked = directory.join("linked");
        let other = directory.join("other");
        fs::write(&original, b"original")?;
        fs::hard_link(&original, &linked)?;
        fs::write(&other, b"different")?;
        let held = File::open(&original)?;
        assert_eq!(
            windows_file_id(&held)?,
            windows_file_id(&File::open(&linked)?)?
        );
        assert_ne!(
            windows_file_id(&held)?,
            windows_file_id(&File::open(&other)?)?
        );
        fs::remove_dir_all(directory)?;
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn generated_temporary_files_keep_active_and_reclaim_abandoned() -> Result<()> {
        let directory = private_windows_generated_root("generated-lease")?;
        let temporary_dir = prepare_generated_temporary_directory(&directory)?;
        let abandoned = generated_temporary_path(&temporary_dir);
        let mut abandoned_file = crate::store::private_file_options().open(&abandoned)?;
        abandoned_file.lock()?;
        abandoned_file.write_all(b"abandoned")?;
        drop(abandoned_file);

        let active = generated_temporary_path(&temporary_dir);
        let mut active_file = crate::store::private_file_options().open(&active)?;
        active_file.lock()?;
        active_file.write_all(b"active")?;
        let _ = persist_generated(&directory, 64, |writer| {
            writer.write_all(b"first child")?;
            Ok(())
        })?;
        assert!(!abandoned.exists());
        assert_eq!(fs::metadata(&active)?.len(), 6);
        drop(active_file);
        let _ = persist_generated(&directory, 64, |writer| {
            writer.write_all(b"second child")?;
            Ok(())
        })?;
        assert!(!active.exists());
        fs::remove_dir_all(directory)?;
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn generated_windows_materialization_is_private_and_concurrent() -> Result<()> {
        let directory = private_windows_generated_root("generated-materialization")?;
        let archive = Path::new("tests/fixtures/relocatable/libdemo.a");
        let expected = fs::read("tests/fixtures/relocatable/demo-x86_64.o")?;
        let first = materialize_entry(archive, 1, &directory, 4096)?;
        assert_eq!(fs::read(&first.path)?, expected);
        crate::windows_path_trust::windows_profile::verify_private_file(&File::open(&first.path)?)?;
        let observed = windows_file_id(&File::open(&first.path)?)?;
        let mut threads = Vec::new();
        for _ in 0..4 {
            let directory = directory.clone();
            threads.push(std::thread::spawn(move || {
                materialize_entry(
                    Path::new("tests/fixtures/relocatable/libdemo.a"),
                    1,
                    &directory,
                    4096,
                )
            }));
        }
        for thread in threads {
            let child = thread.join().unwrap()?;
            assert_eq!(child.path, first.path);
            assert_eq!(windows_file_id(&File::open(&child.path)?)?, observed);
        }
        assert_eq!(fs::read(&first.path)?, expected);
        fs::remove_dir_all(directory)?;
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn generated_windows_two_processes_share_output_directory() -> Result<()> {
        if let Some(directory) = std::env::var_os("ZWORD_GENERATED_WINDOWS_CHILD_DIR") {
            persist_generated(&PathBuf::from(directory), 64, |writer| {
                writer.write_all(b"two process publication")?;
                Ok(())
            })?;
            return Ok(());
        }
        let directory = private_windows_generated_root("generated-two-processes")?;
        let executable = std::env::current_exe()?;
        let mut children = Vec::new();
        for _ in 0..2 {
            children.push(
                std::process::Command::new(&executable)
                    .arg("--exact")
                    .arg("artifact::tests::generated_windows_two_processes_share_output_directory")
                    .env("ZWORD_GENERATED_WINDOWS_CHILD_DIR", &directory)
                    .spawn()?,
            );
        }
        for child in &mut children {
            ensure!(child.wait()?.success(), "generated child process failed");
        }
        let digest = format!("{:x}", Sha256::digest(b"two process publication"));
        let path = directory.join(digest);
        assert_eq!(fs::read(&path)?, b"two process publication");
        crate::windows_path_trust::windows_profile::verify_private_file(&File::open(path)?)?;
        fs::remove_dir_all(directory)?;
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn generated_windows_rejects_shared_output_and_public_digest() -> Result<()> {
        let shared = private_windows_generated_root("generated-shared")?;
        grant_windows_everyone(&shared, "M")?;
        let error = persist_generated(&shared, 64, |writer| {
            writer.write_all(b"must remain private")?;
            Ok(())
        })
        .err()
        .context("shared-writable output directory was accepted")?;
        assert!(error.to_string().contains("generated output"), "{error:#}");
        assert_eq!(fs::read_dir(&shared)?.count(), 0);
        fs::remove_dir_all(&shared)?;

        let attrs = private_windows_generated_root("generated-write-attributes")?;
        grant_windows_everyone(&attrs, "WA")?;
        let error = persist_generated(&attrs, 64, |writer| {
            writer.write_all(b"must not follow reparse")?;
            Ok(())
        })
        .err()
        .context("write-attributes output directory was accepted")?;
        assert!(error.to_string().contains("generated output"), "{error:#}");
        assert_eq!(fs::read_dir(&attrs)?.count(), 0);
        fs::remove_dir_all(&attrs)?;

        let ancestor = private_windows_generated_root("generated-ancestor-attributes")?;
        let child = ancestor.join("child");
        fs::create_dir(&child)?;
        grant_windows_everyone(&ancestor, "WA")?;
        let error = persist_generated(&child, 64, |writer| {
            writer.write_all(b"must not redirect")?;
            Ok(())
        })
        .err()
        .context("write-attributes ancestor was accepted")?;
        assert!(error.to_string().contains("generated output"), "{error:#}");
        assert_eq!(fs::read_dir(&child)?.count(), 0);
        fs::remove_dir_all(&ancestor)?;

        let add_file = private_windows_generated_root("generated-ancestor-add-file")?;
        let child = add_file.join("child");
        fs::create_dir(&child)?;
        grant_windows_everyone(&add_file, "WD")?;
        let error = persist_generated(&child, 64, |writer| {
            writer.write_all(b"must not redirect")?;
            Ok(())
        })
        .err()
        .context("add-file ancestor was accepted")?;
        assert!(error.to_string().contains("generated output"), "{error:#}");
        assert_eq!(fs::read_dir(&child)?.count(), 0);
        fs::remove_dir_all(&add_file)?;

        let private = private_windows_generated_root("generated-public-digest")?;
        let (path, _, _, ()) = persist_generated(&private, 64, |writer| {
            writer.write_all(b"existing bytes")?;
            Ok(())
        })?;
        grant_windows_everyone(&path, "R")?;
        let error = persist_generated(&private, 64, |writer| {
            writer.write_all(b"existing bytes")?;
            Ok(())
        })
        .err()
        .context("public existing digest was accepted")?;
        assert!(
            error.to_string().contains("replacement rights"),
            "{error:#}"
        );
        assert_eq!(fs::read(&path)?, b"existing bytes");
        fs::remove_dir_all(&private)?;
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn generated_windows_rejects_original_junction_alias() -> Result<()> {
        let root = private_windows_generated_root("generated-alias")?;
        let target = root.join("target");
        fs::create_dir(&target)?;
        let alias = root.join("alias");
        let created = std::process::Command::new("cmd")
            .arg("/C")
            .arg("mklink")
            .arg("/J")
            .arg(&alias)
            .arg(&target)
            .output()?;
        ensure!(
            created.status.success(),
            "junction creation failed: {}",
            String::from_utf8_lossy(&created.stderr)
        );
        let error = persist_generated(&alias, 64, |writer| {
            writer.write_all(b"wrong output destination")?;
            Ok(())
        })
        .err()
        .context("original output junction was accepted")?;
        assert!(format!("{error:#}").contains("reparse point"), "{error:#}");
        assert_eq!(fs::read_dir(&target)?.count(), 0);
        fs::remove_dir(alias)?;
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn generated_windows_accepts_owner_rights_ace() -> Result<()> {
        let root = private_windows_generated_root("generated-owner-rights")?;
        let granted = std::process::Command::new("icacls")
            .arg(&root)
            .arg("/grant")
            .arg("*S-1-3-4:(OI)(CI)(F)")
            .output()?;
        ensure!(
            granted.status.success(),
            "icacls failed: {}",
            String::from_utf8_lossy(&granted.stderr)
        );
        let (path, _, _, ()) = persist_generated(&root, 64, |writer| {
            writer.write_all(b"owner only")?;
            Ok(())
        })?;
        assert_eq!(fs::read(&path)?, b"owner only");
        crate::windows_path_trust::windows_profile::verify_private_file(&File::open(path)?)?;
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn generated_windows_waits_for_locked_existing_digest() -> Result<()> {
        let root = private_windows_generated_root("generated-locked-digest")?;
        let payload = b"same digest from another process";
        let (path, size, digest, ()) = persist_generated(&root, 64, |writer| {
            writer.write_all(payload)?;
            Ok(())
        })?;
        let locked = OpenOptions::new().read(true).write(true).open(&path)?;
        locked.lock()?;
        let start = std::sync::Arc::new(std::sync::Barrier::new(2));
        let worker_start = start.clone();
        let worker = std::thread::spawn(move || {
            worker_start.wait();
            verify_materialized_after_publish(&path, size, &digest)
        });
        start.wait();
        std::thread::sleep(std::time::Duration::from_millis(100));
        let waited = !worker.is_finished();
        drop(locked);
        worker.join().unwrap()?;
        ensure!(waited, "locked digest was read before release");
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn generated_temporary_cleanup_has_a_finite_entry_budget() -> Result<()> {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "zword-generated-cleanup-cap-{}-{stamp}",
            std::process::id()
        ));
        fs::create_dir(&root)?;
        let temporary_dir = prepare_generated_temporary_directory(&root)?;
        for index in 0..=MAX_GENERATED_TEMP_ENTRIES {
            fs::write(temporary_dir.join(format!("unrelated-{index}")), b"x")?;
        }
        let error = cleanup_abandoned_generated(&temporary_dir)
            .err()
            .context("unbounded temporary scan was accepted")?;
        assert!(error.to_string().contains("too many entries"));
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn slb2_sweep_guidance_describes_available_actions() -> Result<()> {
        let directory = temporary_path(&std::env::temp_dir());
        fs::create_dir(&directory)?;
        let result = (|| -> Result<()> {
            let path = directory.join("firmware-without-extension");
            fs::write(&path, slb2::MAGIC)?;
            let guidance = crate::sweep::unsupported_input(&path).context("missing sweep route")?;
            assert!(guidance.contains("CLI inspect or MCP inspect_artifact"));
            assert!(guidance.contains("outer entries and file offsets"));
            assert!(guidance.contains("Opening inner payloads is unsupported"));
            assert!(guidance.contains("standalone native executable"));
            Ok(())
        })();
        fs::remove_dir_all(directory)?;
        result
    }

    #[test]
    fn playstation_sfo_magic_routes_to_metadata_only() -> Result<()> {
        let directory = temporary_path(&std::env::temp_dir());
        fs::create_dir(&directory)?;
        let result = (|| -> Result<()> {
            let path = directory.join("param-without-extension");
            fs::write(&path, b"\0PSF")?;
            assert_eq!(kind(&path)?, ArtifactKind::PlayStationSfo);
            let info = serde_json::to_value(inspect(&path, 1)?)?;
            assert_eq!(info["kind"], "playstation_sfo");
            assert_eq!(info["playstation_sfo"]["status"], "failed");
            assert!(info.get("image").is_none());
            assert!(info.get("orbis_pkg").is_none());
            let guidance = crate::sweep::unsupported_input(&path).context("missing sweep route")?;
            assert!(guidance.contains("inspect_artifact"));
            let output = directory.join("children");
            let error = materialize_entry(&path, 0, &output, 64)
                .err()
                .context("SFO metadata unexpectedly materialized as a member")?;
            assert_eq!(
                error.downcast_ref::<io::Error>().map(io::Error::kind),
                Some(io::ErrorKind::Unsupported),
            );
            assert!(!output.exists());
            Ok(())
        })();
        fs::remove_dir_all(directory)?;
        result
    }

    #[test]
    fn legacy_playstation_pkg_magic_routes_to_metadata_only() -> Result<()> {
        let directory = temporary_path(&std::env::temp_dir());
        fs::create_dir(&directory)?;
        let result = (|| -> Result<()> {
            let path = directory.join("package-without-extension");
            fs::write(&path, b"\x7fPKG")?;
            assert_eq!(kind(&path)?, ArtifactKind::PlayStationPkg);
            let info = serde_json::to_value(inspect(&path, 1)?)?;
            assert_eq!(info["kind"], "playstation_pkg");
            assert_eq!(info["playstation_pkg"]["status"], "failed");
            assert!(info.get("image").is_none());
            assert!(info.get("orbis_pkg").is_none());
            let guidance = crate::sweep::unsupported_input(&path).context("missing sweep route")?;
            assert!(guidance.contains("inspect_artifact"));
            let output = directory.join("children");
            let error = materialize_entry(&path, 0, &output, 64)
                .err()
                .context("package payload unexpectedly materialized")?;
            assert_eq!(
                error.downcast_ref::<io::Error>().map(io::Error::kind),
                Some(io::ErrorKind::Unsupported),
            );
            assert!(!output.exists());
            Ok(())
        })();
        fs::remove_dir_all(directory)?;
        result
    }

    #[test]
    fn xbox_game_volume_wins_over_a_leading_iso9660_compatibility_volume() -> Result<()> {
        fn both_u16(bytes: &mut [u8], value: u16) {
            bytes[..2].copy_from_slice(&value.to_le_bytes());
            bytes[2..4].copy_from_slice(&value.to_be_bytes());
        }

        fn both_u32(bytes: &mut [u8], value: u32) {
            bytes[..4].copy_from_slice(&value.to_le_bytes());
            bytes[4..8].copy_from_slice(&value.to_be_bytes());
        }

        fn record(name: &[u8], lba: u32, size: u32, flags: u8) -> Vec<u8> {
            let length = 33 + name.len() + usize::from(name.len().is_multiple_of(2));
            let mut bytes = vec![0; length];
            bytes[0] = length as u8;
            both_u32(&mut bytes[2..10], lba);
            both_u32(&mut bytes[10..18], size);
            bytes[18..25].copy_from_slice(&[126, 1, 1, 0, 0, 0, 0]);
            bytes[25] = flags;
            both_u16(&mut bytes[28..32], 1);
            bytes[32] = name.len() as u8;
            bytes[33..33 + name.len()].copy_from_slice(name);
            bytes
        }

        const BLOCK: usize = 2048;
        const XBOX_BASE: u64 = 0x02080000;
        const XBOX_MAGIC: &[u8] = b"MICROSOFT*XBOX*MEDIA";
        let directory = temporary_path(&std::env::temp_dir());
        fs::create_dir(&directory)?;
        let result = (|| -> Result<()> {
            let path = directory.join("dual-disc.iso");
            let output = directory.join("output");
            let mut file = File::create(&path)?;
            let mut iso = vec![0; 22 * BLOCK];
            let pvd = &mut iso[16 * BLOCK..17 * BLOCK];
            pvd[..7].copy_from_slice(b"\x01CD001\x01");
            pvd[8..72].fill(b' ');
            pvd[40..45].copy_from_slice(b"VIDEO");
            both_u32(&mut pvd[80..88], 22);
            both_u16(&mut pvd[120..124], 1);
            both_u16(&mut pvd[124..128], 1);
            both_u16(&mut pvd[128..132], BLOCK as u16);
            both_u32(&mut pvd[132..140], 10);
            pvd[140..144].copy_from_slice(&18u32.to_le_bytes());
            pvd[148..152].copy_from_slice(&19u32.to_be_bytes());
            pvd[156..190].copy_from_slice(&record(&[0], 20, BLOCK as u32, 2));
            pvd[881] = 1;
            iso[17 * BLOCK..17 * BLOCK + 7].copy_from_slice(b"\xffCD001\x01");
            iso[18 * BLOCK..18 * BLOCK + 10].copy_from_slice(&[1, 0, 20, 0, 0, 0, 1, 0, 0, 0]);
            iso[19 * BLOCK..19 * BLOCK + 10].copy_from_slice(&[1, 0, 0, 0, 0, 20, 0, 1, 0, 0]);
            let records = [
                record(&[0], 20, BLOCK as u32, 2),
                record(&[1], 20, BLOCK as u32, 2),
                record(b"VIDEO.DAT;1", 21, 5, 0),
            ]
            .concat();
            iso[20 * BLOCK..20 * BLOCK + records.len()].copy_from_slice(&records);
            iso[21 * BLOCK..21 * BLOCK + 5].copy_from_slice(b"video");
            file.write_all(&iso)?;

            let descriptor_offset = XBOX_BASE + (32 * BLOCK) as u64;
            let mut xbox = [0; 3 * BLOCK];
            xbox[..20].copy_from_slice(XBOX_MAGIC);
            xbox[20..24].copy_from_slice(&33u32.to_le_bytes());
            xbox[24..28].copy_from_slice(&25u32.to_le_bytes());
            xbox[BLOCK + 4..BLOCK + 8].copy_from_slice(&34u32.to_le_bytes());
            xbox[BLOCK + 8..BLOCK + 12].copy_from_slice(&4u32.to_le_bytes());
            xbox[BLOCK + 12] = 0x20;
            xbox[BLOCK + 13] = 11;
            xbox[BLOCK + 14..BLOCK + 25].copy_from_slice(b"default.xbe");
            xbox[2 * BLOCK..2 * BLOCK + 4].copy_from_slice(b"XBEH");
            file.seek(SeekFrom::Start(descriptor_offset))?;
            file.write_all(&xbox)?;

            // A leading-marker lookalike does not displace the valid ISO volume.
            let weak = inspect(&path, 4)?;
            assert_eq!(kind(&path)?, ArtifactKind::Iso9660);
            assert_eq!(weak.kind, ArtifactKind::Iso9660);
            let video = weak.iso9660.unwrap();
            assert_eq!(video.status, DiscStatus::Complete);
            assert_eq!(video.entries[0].path, "/VIDEO.DAT;1");
            let child = materialize_entry(&path, 0, &output, 5)?;
            assert_eq!(fs::read(child.path)?, b"video");
            assert!(child.disc_member.is_some());

            file.seek(SeekFrom::Start(descriptor_offset + (BLOCK - 20) as u64))?;
            file.write_all(XBOX_MAGIC)?;
            let strong = inspect(&path, 4)?;
            assert_eq!(kind(&path)?, ArtifactKind::Xdvdfs);
            assert_eq!(strong.kind, ArtifactKind::Xdvdfs);
            assert!(strong.iso9660.is_none());
            let game = strong.xdvdfs.unwrap();
            assert_eq!(game.status, xdvdfs::DiscStatus::Complete);
            assert_eq!(game.layout.volume_offset, XBOX_BASE);
            assert_eq!(game.entries[0].path, "/default.xbe");
            let child = materialize_entry(&path, 0, &output, 4)?;
            assert_eq!(child.kind, ArtifactKind::Xbe);
            assert_eq!(fs::read(child.path)?, b"XBEH");
            assert_eq!(child.xdvdfs_member.unwrap().entry, game.entries[0]);

            // Native header routing still precedes both embedded filesystems.
            file.seek(SeekFrom::Start(0))?;
            file.write_all(xbe::MAGIC)?;
            assert_eq!(kind(&path)?, ArtifactKind::Xbe);
            Ok(())
        })();
        fs::remove_dir_all(directory)?;
        result
    }

    #[test]
    fn psx_exe_detects_and_maps_original_payload_instead_of_the_container() -> Result<()> {
        let directory = temporary_path(&std::env::temp_dir());
        fs::create_dir(&directory)?;
        let result = (|| -> Result<()> {
            let path = directory.join("without-an-exe-extension");
            let mut bytes = vec![0; 2 * psx::HEADER_SIZE + 4];
            bytes[..8].copy_from_slice(psx::MAGIC);
            bytes[0x10..0x14].copy_from_slice(&0x8001_0004_u32.to_le_bytes());
            bytes[0x18..0x1c].copy_from_slice(&0x8001_0000_u32.to_le_bytes());
            bytes[0x1c..0x20].copy_from_slice(&0x800_u32.to_le_bytes());
            // The optional zero-fill range is not original file-backed memory.
            bytes[0x28..0x2c].copy_from_slice(&0x8001_0800_u32.to_le_bytes());
            bytes[0x2c..0x30].copy_from_slice(&0x100_u32.to_le_bytes());
            let original = 0x03e0_0008_u32.to_le_bytes(); // jr $ra
            bytes[0x804..0x808].copy_from_slice(&original);
            bytes[0x1000..].fill(0xa5); // Appended bytes are not part of the declared load.
            fs::write(&path, &bytes)?;
            let inspected = inspect(&path, 16)?;
            assert_eq!(inspected.kind, ArtifactKind::PsxExe);
            assert!(inspected.image_status.is_none());
            let info = inspected.image.unwrap();
            assert_eq!(info.format, psx::FORMAT);
            assert_eq!(info.architecture, psx::ARCHITECTURE);
            assert_eq!(info.entry, Some(0x8001_0004));
            assert_eq!(info.segments.len(), 1);
            assert_eq!(info.segments[0].file_offset, 0x800);
            assert_eq!(info.segments[0].file_size, 0x800);
            let image = Image::open(&path)?;
            let mapped = image.read_mapped_bytes(0x8001_0004, 4)?;
            assert_eq!(mapped.file_offset, 0x804);
            assert_eq!(mapped.bytes, original);
            assert!(image.read_mapped_bytes(0x8001_0800, 1).is_err());
            assert!(!image.is_executable_address(0x8001_0800));
            drop(image);

            // A valid alternative RAM alias for PC is unsupported until the
            // image model can represent the separately addressed mapping.
            bytes[0x10..0x14].copy_from_slice(&0xa001_0004_u32.to_le_bytes());
            fs::write(&path, &bytes)?;
            let outside = inspect(&path, 16)?;
            assert_eq!(outside.kind, ArtifactKind::PsxExe);
            assert_eq!(outside.image_status.unwrap().status, "unsupported");
            fs::write(&path, &bytes[..0xfff])?;
            let truncated = inspect(&path, 16)?;
            assert_eq!(truncated.kind, ArtifactKind::PsxExe);
            assert_eq!(truncated.image_status.unwrap().status, "malformed");
            Ok(())
        })();
        fs::remove_dir_all(directory)?;
        result
    }

    #[test]
    fn only_the_supported_mips_elf_profile_names_the_decoder_architecture() -> Result<()> {
        let directory = temporary_path(&std::env::temp_dir());
        fs::create_dir(&directory)?;
        let result = (|| -> Result<()> {
            let path = directory.join("mips.elf");
            let mut data = [0_u8; 52];
            data[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
            data[16..18].copy_from_slice(&2_u16.to_le_bytes()); // ET_EXEC.
            data[18..20].copy_from_slice(&8_u16.to_le_bytes()); // EM_MIPS.
            data[20..24].copy_from_slice(&1_u32.to_le_bytes()); // EV_CURRENT.
            data[40..42].copy_from_slice(&52_u16.to_le_bytes());
            // MIPS-I O32 little-endian executables keep the PlayStation
            // profile; MIPS II O32 is the MIPS32/64 family (batch 10b);
            // MIPS32r6 stays unsupported under the generic name.
            for (flags, expected) in [
                (0x1007_u32, "mipsel"),
                (0x1000_1001, "mips32le"),
                (0x9000_1001, "mips"),
            ] {
                data[36..40].copy_from_slice(&flags.to_le_bytes());
                fs::write(&path, data)?;
                let info = inspect(&path, 16)?.image.unwrap();
                assert_eq!(info.architecture, expected);
                let mut source = crate::nav_format::Source::from_bytes(data.to_vec());
                let layout = crate::nav_format::parse(&mut source)?.unwrap();
                assert_eq!(layout.architecture, expected);
            }
            Ok(())
        })();
        fs::remove_dir_all(directory)?;
        result
    }

    #[test]
    fn recognizes_img4_and_materializes_only_the_declared_payload() -> Result<()> {
        let directory = temporary_path(&std::env::temp_dir());
        fs::create_dir(&directory)?;
        let path = directory.join("wrapper");
        fs::write(
            &path,
            b"\x30\x16\x16\x04IM4P\x16\x04krnl\x16\x04test\x04\x02\x90\xc3",
        )?;
        let result = (|| {
            assert_eq!(kind(&path)?, ArtifactKind::Img4);
            let info = inspect(&path, 4)?;
            assert_eq!(info.img4.as_ref().unwrap().payload.offset, 22);
            assert_eq!(info.img4.as_ref().unwrap().payload.length, 2);
            let child_directory = directory.join("children");
            assert!(materialize_img4_payload(&path, &child_directory, 1).is_err());
            assert!(!child_directory.exists());
            let child = materialize_img4_payload(&path, &child_directory, 2)?;
            assert_eq!(child.offset, 22);
            assert_eq!(fs::read(&child.path)?, [0x90, 0xc3]);
            Ok(())
        })();
        fs::remove_dir_all(directory)?;
        result
    }

    #[test]
    fn java_class_does_not_enter_fat_macho_parser() -> Result<()> {
        let path = temporary_path(&std::env::temp_dir());
        fs::write(&path, b"\xca\xfe\xba\xbe\x00\x00\x00\x3d\x00\x01\x01\x02")?;
        let result = (|| {
            assert_eq!(kind(&path)?, ArtifactKind::JavaClass);
            assert_eq!(inspect(&path, 1)?.kind, ArtifactKind::JavaClass);
            Ok(())
        })();
        fs::remove_file(path)?;
        result
    }

    #[test]
    fn durable_macho_slice_checks_every_architecture_range() -> Result<()> {
        let path = temporary_path(&std::env::temp_dir());
        let result = (|| {
            let mut image = vec![0; 176];
            image[..8].copy_from_slice(b"\xca\xfe\xba\xbf\x00\x00\x00\x02");
            for (index, offset) in [128_u64, 160].into_iter().enumerate() {
                let start = 8 + index * 32;
                image[start..start + 4].copy_from_slice(&0x0100_0007_u32.to_be_bytes());
                image[start + 8..start + 16].copy_from_slice(&offset.to_be_bytes());
                image[start + 16..start + 24].copy_from_slice(&16_u64.to_be_bytes());
                image[start + 24..start + 28].copy_from_slice(&4_u32.to_be_bytes());
            }
            image[128..144].fill(0x11);
            image[160..176].fill(0x22);
            fs::write(&path, &image)?;
            let mut file = File::open(&path)?;
            file.seek(SeekFrom::End(0))?;
            let slice = read_macho_slice(&mut file, 1)?;
            assert_eq!((slice.index, slice.offset, slice.size), (1, 160, 16));
            assert!(read_macho_slice(&mut file, 2).is_err());
            drop(file);

            let bytes = macho_slice_view::read_bytes(&path, 1, 14, 64)?;
            assert_eq!(
                (bytes.offset, bytes.file_offset, bytes.slice_size),
                (14, 174, 16)
            );
            assert_eq!(bytes.data_base64, "IiI=");
            assert_eq!(bytes.next_offset, None);
            let bytes = macho_slice_view::read_bytes(&path, 0, 0, 1)?;
            assert_eq!(bytes.data_base64, "EQ==");
            assert_eq!(bytes.next_offset, Some(1));
            let eof = macho_slice_view::read_bytes(&path, 1, 16, 1)?;
            assert!(eof.data_base64.is_empty() && eof.next_offset.is_none());
            assert!(macho_slice_view::read_bytes(&path, 1, 17, 1).is_err());
            assert!(macho_slice_view::read_bytes(&path, 1, 16, 65_537).is_err());

            for (field, value, message) in [
                (48, 64_u64, "overlaps its table"),
                (48, 128, "overlap"),
                (48, 159, "invalid alignment"),
                (48, 176, "extends beyond"),
                (56, 0, "is empty"),
                (64, 1, "nonzero reserved field"),
            ] {
                let mut malformed = image.clone();
                malformed[field..field + 8].copy_from_slice(&value.to_be_bytes());
                // The last case writes alignment and reserved together.
                fs::write(&path, &malformed)?;
                let error = read_macho_slice(&mut File::open(&path)?, 0)
                    .err()
                    .context("strict selection accepted an invalid table")?;
                assert!(error.to_string().contains(message), "{error}");
                if message != "extends beyond" {
                    let inspected = inspect(&path, 1)?.fat.unwrap();
                    assert_eq!(inspected.total_slices, 2);
                }
            }
            let mut swapped = vec![0; 68];
            swapped[..8].copy_from_slice(b"\xbe\xba\xfe\xca\x01\x00\x00\x00");
            for (start, value) in [(8, 0x0100_000c_u32), (12, 2), (16, 64), (20, 4), (24, 6)] {
                swapped[start..start + 4].copy_from_slice(&value.to_le_bytes());
            }
            fs::write(&path, swapped)?;
            let slice = read_macho_slice(&mut File::open(&path)?, 0)?;
            assert_eq!((slice.cpu_type, slice.cpu_subtype), (0x0100_000c, 2));
            assert_eq!((slice.offset, slice.size), (64, 4));
            Ok(())
        })();
        fs::remove_file(path)?;
        result
    }

    #[test]
    fn materialization_verifies_existing_digest_and_rejects_short_input() -> Result<()> {
        let dir = temporary_path(&std::env::temp_dir());
        fs::create_dir(&dir)?;
        let result = (|| {
            let (path, _, _) = persist_stream(&mut &b"abc"[..], &dir, 3)?;
            let (reused, _, _) = persist_stream(&mut &b"abc"[..], &dir, 3)?;
            assert_eq!(path, reused);
            fs::write(&path, b"xyz")?;
            assert!(persist_stream(&mut &b"abc"[..], &dir, 3).is_err());
            assert!(persist_stream(&mut &b"xyz"[..], &dir, 4).is_err());
            assert!(dir.join(GENERATED_TEMP_DIRECTORY).is_dir());
            assert_eq!(fs::read_dir(&dir)?.count(), 2);
            assert_eq!(fs::read(path)?, b"xyz");
            Ok(())
        })();
        fs::remove_dir_all(dir)?;
        result
    }

    #[test]
    fn concurrent_materializations_publish_one_blob() -> Result<()> {
        let dir = temporary_path(&std::env::temp_dir());
        fs::create_dir(&dir)?;
        let result = (|| {
            let barrier = std::sync::Barrier::new(2);
            std::thread::scope(|scope| -> Result<()> {
                let publish = || {
                    barrier.wait();
                    persist_stream(&mut &b"shared"[..], &dir, 6)
                };
                let left = scope.spawn(publish);
                let right = scope.spawn(publish);
                assert_eq!(
                    left.join().expect("first worker")?,
                    right.join().expect("second worker")?
                );
                Ok(())
            })?;
            assert!(dir.join(GENERATED_TEMP_DIRECTORY).is_dir());
            assert_eq!(fs::read_dir(&dir)?.count(), 2);
            Ok(())
        })();
        fs::remove_dir_all(dir)?;
        result
    }

    #[test]
    fn archive_pages_and_materialization_keep_absolute_member_indexes() -> Result<()> {
        let dir = temporary_path(&std::env::temp_dir());
        fs::create_dir(&dir)?;
        let result = (|| {
            let zip_path = dir.join("sample.zip");
            let mut zip = zip::ZipWriter::new(File::create(&zip_path)?);
            for name in ["first", "second", "third"] {
                let options = zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Stored);
                zip.start_file(name, options)?;
                zip.write_all(name.as_bytes())?;
            }
            zip.finish()?;
            let page = inspect_page(&zip_path, 1, 1)?.archive.context("ZIP page")?;
            assert_eq!(page.entries[0].index, 1);
            assert_eq!(page.next_offset, Some(2));
            let output = materialize_zip_entry(&zip_path, 1, &dir, 64)?;
            assert_eq!(output.entry_name, "second");
            let bytes = fs::read(&zip_path)?;
            let source = output
                .source
                .as_ref()
                .expect("a ZIP member has a ZIP source");
            let local = source.headers.local_header_offset as usize;
            let central = source.headers.central_directory_offset as usize;
            let stored = output.source.as_ref().unwrap().stored_offset as usize;
            assert_eq!(&bytes[local..local + 4], b"PK\x03\x04");
            assert_eq!(&bytes[central..central + 4], b"PK\x01\x02");
            assert_eq!(
                page.entries[0].headers.central_directory_offset,
                central as u64
            );
            assert_eq!(output.source.as_ref().unwrap().stored_size, 6);
            assert_eq!(&bytes[stored..stored + 6], b"second");
            assert_eq!(fs::read(output.path)?, b"second");
            Ok(())
        })();
        fs::remove_dir_all(dir)?;
        result
    }

    #[test]
    fn archive_members_are_filtered_by_name_and_keep_their_indexes() -> Result<()> {
        use std::io::Write;
        let dir = temporary_path(&std::env::temp_dir());
        fs::create_dir(&dir)?;
        let result = (|| {
            let path = dir.join("firmware.ipsw");
            let mut zip = zip::ZipWriter::new(File::create(&path)?);
            for name in [
                "BuildManifest.plist",
                "kernelcache.release.v53",
                "Firmware/all_flash/LLB.im4p",
                "KernelCache.research",
            ] {
                zip.start_file(name, zip::write::SimpleFileOptions::default())?;
                zip.write_all(name.as_bytes())?;
            }
            zip.finish()?;
            // Two names contain "kernelcache" when case is ignored: indexes 1 and 3.
            let all = archive_members_containing(&path, "KERNELCACHE", 0, 8)?;
            assert_eq!(all.total_entries, 2);
            let indexes: Vec<usize> = all.entries.iter().map(|entry| entry.index).collect();
            assert_eq!(indexes, [1, 3]);
            assert_eq!(all.next_offset, None);
            let second = archive_members_containing(&path, "kernelcache", 1, 1)?;
            assert_eq!(second.entries.len(), 1);
            assert_eq!(second.entries[0].name, "KernelCache.research");
            assert_eq!(second.offset, 1);
            let first = archive_members_containing(&path, "kernelcache", 0, 1)?;
            assert_eq!(first.next_offset, Some(1));
            assert!(first.has_more);
            let none = archive_members_containing(&path, "sep-firmware", 0, 8)?;
            assert_eq!(none.total_entries, 0);
            Ok(())
        })();
        fs::remove_dir_all(dir)?;
        result
    }

    #[test]
    fn apk_dex_members_page_standard_root_names_in_numeric_order() -> Result<()> {
        let dir = temporary_path(&std::env::temp_dir());
        fs::create_dir(&dir)?;
        let result = (|| {
            let path = dir.join("app.apk");
            let mut zip = zip::ZipWriter::new(File::create(&path)?);
            let options = zip::write::SimpleFileOptions::default();
            for name in [
                "classes10.dex",
                "nested/classes3.dex",
                "classes01.dex",
                "classes.dex",
                "classes1.dex",
                "classes2.dex",
                "CLASSES3.dex",
                "classes+4.dex",
                "classes3.dex.bak",
            ] {
                zip.start_file(name, options)?;
                zip.write_all(b"entry")?;
            }
            zip.add_directory("classes4.dex/", options)?;
            zip.finish()?;

            let first = apk_dex_members(&path, 0, 2)?;
            assert_eq!(first.total_entries, 3);
            assert_eq!(first.next_offset, Some(2));
            assert!(first.has_more);
            assert_eq!(
                first
                    .entries
                    .iter()
                    .map(|entry| (entry.name.as_str(), entry.index))
                    .collect::<Vec<_>>(),
                [("classes.dex", 3), ("classes2.dex", 5)]
            );
            let second = apk_dex_members(&path, 2, 2)?;
            assert_eq!(second.offset, 2);
            assert_eq!(second.entries[0].name, "classes10.dex");
            assert_eq!(second.entries[0].index, 0);
            assert_eq!(second.next_offset, None);
            assert!(!second.has_more);

            // Give both entries the exact same name in the central and local
            // headers to exercise a valid ZIP with ambiguous member names.
            let mut bytes = fs::read(&path)?;
            let positions: Vec<_> = bytes
                .windows(b"classes1.dex".len())
                .enumerate()
                .filter_map(|(at, name)| (name == b"classes1.dex").then_some(at))
                .collect();
            assert_eq!(positions.len(), 2);
            for at in positions {
                bytes[at..at + b"classes2.dex".len()].copy_from_slice(b"classes2.dex");
            }
            fs::write(&path, bytes)?;
            let error = apk_dex_members(&path, 0, 1)
                .err()
                .context("duplicate outside first page")?;
            assert!(error.to_string().contains("ZIP indexes 4 and 5"));
            Ok(())
        })();
        fs::remove_dir_all(dir)?;
        result
    }

    #[test]
    fn fat_pages_and_materialization_keep_absolute_slice_indexes() -> Result<()> {
        let dir = temporary_path(&std::env::temp_dir());
        fs::create_dir(&dir)?;
        let result = (|| {
            let path = dir.join("universal");
            let mut fat = vec![0_u8; 50];
            fat[..4].copy_from_slice(b"\xca\xfe\xba\xbe");
            fat[4..8].copy_from_slice(&2_u32.to_be_bytes());
            fat[16..20].copy_from_slice(&48_u32.to_be_bytes());
            fat[20..24].copy_from_slice(&1_u32.to_be_bytes());
            fat[36..40].copy_from_slice(&49_u32.to_be_bytes());
            fat[40..44].copy_from_slice(&1_u32.to_be_bytes());
            fat[48..].copy_from_slice(b"ab");
            fs::write(&path, fat)?;
            let page = inspect_page(&path, 1, 1)?.fat.context("fat page")?;
            assert_eq!(page.slices[0].index, 1);
            assert_eq!(page.next_offset, None);
            let output = materialize_macho_slice(&path, 1, &dir, 64)?;
            assert_eq!(fs::read(output.path)?, b"b");
            Ok(())
        })();
        fs::remove_dir_all(dir)?;
        result
    }
}
