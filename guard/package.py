"""Package the signed allow-listed app, preserving its executable bit on macOS."""
from pathlib import Path
import hashlib
import plistlib
import stat
import sys
import zipfile

app = Path(sys.argv[1])
root = Path('dist')
version = plistlib.loads((app/'Contents/Info.plist').read_bytes())['CFBundleShortVersionString']
archive = root / f'Claude-Guard-{version}-macOS.zip'
files = [(path, app.name + '/' + path.relative_to(app).as_posix())
         for path in sorted(app.rglob('*')) if path.is_file()]
files.append((Path('README.md'), '先读我.txt'))
with zipfile.ZipFile(archive.with_suffix('.tmp'), 'w') as output:
    for path, name in files:
        if path.is_symlink() or path.stat().st_size > 5_000_000:
            raise RuntimeError('Unexpected file in release bundle')
        mode = 0o755 if name.endswith('/MacOS/ClaudeResidentialGuard') else 0o644
        entry = zipfile.ZipInfo(f'Claude Guard {version}/{name}', (2026, 1, 1, 0, 0, 0))
        entry.create_system = 3
        entry.external_attr = (stat.S_IFREG | mode) << 16
        output.writestr(entry, path.read_bytes(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
archive.with_suffix('.tmp').replace(archive)
digest = hashlib.sha256(archive.read_bytes()).hexdigest()
archive.with_suffix('.zip.sha256').write_text(f'{digest}  {archive.name}\n')
print(archive, digest)
