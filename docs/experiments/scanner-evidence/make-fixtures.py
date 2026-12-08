"""Build docker-archive image tarballs with controlled contents. Usage: make-fixtures.py <out-dir>"""
import hashlib, io, json, pathlib, sys, tarfile, zipfile

out = pathlib.Path(sys.argv[1]); out.mkdir(parents=True, exist_ok=True)

def image(name, files):
    layer = io.BytesIO()
    with tarfile.open(fileobj=layer, mode="w") as tf:
        for path, data in files.items():
            data = data.encode() if isinstance(data, str) else data
            ti = tarfile.TarInfo(path); ti.size = len(data); ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(data))
    layer = layer.getvalue()
    cfg = json.dumps({"architecture": "amd64", "os": "linux", "config": {},
        "rootfs": {"type": "layers", "diff_ids": ["sha256:" + hashlib.sha256(layer).hexdigest()]}}).encode()
    manifest = json.dumps([{"Config": "config.json", "RepoTags": [f"fixture/{name}:1"], "Layers": ["layer.tar"]}]).encode()
    with tarfile.open(out / f"{name}.tar", "w") as tf:
        for n, d in (("manifest.json", manifest), ("config.json", cfg), ("layer.tar", layer)):
            ti = tarfile.TarInfo(n); ti.size = len(d); tf.addfile(ti, io.BytesIO(d))

def osr(i, v, extra=""):
    return f'ID={i}\nVERSION_ID="{v}"\nNAME="{i}"\nPRETTY_NAME="{i} {v}"\n{extra}'

# deliberately old versions with published vulnerabilities
DPKG = "".join(f"Package: {p}\nStatus: install ok installed\nArchitecture: amd64\nVersion: {v}\n\n"
               for p, v in (("openssl", "1.1.0-1"), ("bash", "4.0-1"), ("zlib1g", "1:1.2.0-1")))
APK = "".join(f"P:{p}\nV:{v}\nA:x86_64\no:{p}\n\n" for p, v in (("openssl", "1.1.0-r0"), ("zlib", "1.2.0-r0")))

def deb(i, v, extra=""): return {"etc/os-release": osr(i, v, extra), "etc/debian_version": v + "\n", "var/lib/dpkg/status": DPKG}
def apk(i, v): return {"etc/os-release": osr(i, v), "lib/apk/db/installed": APK}

image("deb12", deb("debian", "12"))
image("deb10", deb("debian", "10"))
image("deb10-point", deb("debian", "10.13"))
image("deb99-unreleased", deb("debian", "99"))
image("unknown-distro", deb("acmelinux", "1.0"))
image("deb-no-osrelease", {"var/lib/dpkg/status": DPKG})
image("deb-no-pkgdb", {"etc/os-release": osr("debian", "12"), "etc/debian_version": "12\n", "usr/bin/placeholder": "x"})
image("alpine399-unreleased", apk("alpine", "3.99.0"))
image("alpine319", apk("alpine", "3.19.9"))
image("supportend-past", deb("debian", "12", 'SUPPORT_END="2020-01-01"\n'))

def jar(entries):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for n, d in entries.items(): z.writestr(n, d)
    return b.getvalue()

def mvn(g, a, v):
    return {"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n",
            f"META-INF/maven/{g}/{a}/pom.properties": f"groupId={g}\nartifactId={a}\nversion={v}\n"}

log4j = jar(mvn("org.apache.logging.log4j", "log4j-core", "2.14.1"))
war = jar({**mvn("com.example", "web", "1.0"), "WEB-INF/lib/log4j-core-2.14.1.jar": log4j})
ear = jar({**mvn("com.example", "ent", "1.0"), "web.war": war})
image("java-nested", {"app/log4j-core-2.14.1.jar": log4j, "app/app.war": war, "app/app.ear": ear})
image("java-corrupt", {"app/broken.jar": log4j[: len(log4j) // 2],
                       "app/outer.war": jar({**mvn("com.example", "web", "1.0"), "WEB-INF/lib/inner.jar": log4j[:60]})})
image("corrupt-manifests", {
    "app/node_modules/broken/package.json": '{"name": "broken", "version": ',
    "usr/lib/python3/site-packages/x-1.0.dist-info/METADATA": b"\x00\x01\x02garbage",
    "var/lib/dpkg/status": b"\x00\x01\x02not a dpkg database",
    "etc/os-release": osr("debian", "12"), "etc/debian_version": "12\n"})
image("unidentified-binary", {"usr/local/bin/mystery": b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + b"\x02\x00\x3e\x00" + b"\x00" * 200})
