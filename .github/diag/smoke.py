# Temporary diagnostic: run the release smoke checks against a plain build and show server logs on failure.
import importlib.util, pathlib, shutil, sys, tempfile, traceback
sys.path.insert(0, "scripts")
spec = importlib.util.spec_from_file_location("vra", "scripts/verify-release-archive.py")
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
exe = ".exe" if sys.platform == "win32" else ""
w = pathlib.Path(tempfile.mkdtemp())
pkg = w / "pkg"; (pkg / "scripts").mkdir(parents=True)
for b in ("zword", "zword-mcp"): shutil.copy2(f"target/release/{b}{exe}", pkg / f"{b}{exe}")
shutil.copy2("scripts/verify-arm64e-call-coverage.py", pkg / "scripts")
cli, mcp = pkg / f"zword{exe}", pkg / f"zword-mcp{exe}"
env = m.environment(w)
try:
    print("arm64e:", m.verify_arm64e_coverage(cli, env)["outcome"])
    m.smoke(cli, mcp, pathlib.Path(m.FIXTURE).resolve(), w, env); print("smoke ok")
    m.boundary_smoke(cli, mcp, pathlib.Path(m.FIXTURE).resolve(), w / "boundaries", env, False); print("boundary smoke ok")
except BaseException:
    traceback.print_exc()
    for p in sorted(w.rglob("*.stderr")):
        print(f"===== {p.relative_to(w)}\n{p.read_text(errors='replace')[-6000:]}")
    for p in sorted(w.rglob("*")):
        if p.is_dir() and p.relative_to(w).parts[0] in ("home", "temp", "store", "samples"):
            print("dir", oct(p.stat().st_mode), p.stat().st_uid, p)
    sys.exit(1)
