"""Images for package paths and damaged files. Usage: make_images.py OUT_DIR GO_BINARY"""
import gzip, hashlib, io, json, pathlib, sys, tarfile, zipfile

out = pathlib.Path(sys.argv[1]); out.mkdir(parents=True, exist_ok=True)
gobin = pathlib.Path(sys.argv[2]).read_bytes()

def tar(files):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as tf:
        for path, data in files.items():
            data = data.encode() if isinstance(data, str) else data
            ti = tarfile.TarInfo(path); ti.size = len(data); ti.mode = 0o755 if "bin/" in path else 0o644
            tf.addfile(ti, io.BytesIO(data))
    return b.getvalue()

def image(name, files):
    layer = tar(files)
    cfg = json.dumps({"architecture": "amd64", "os": "linux", "config": {},
        "rootfs": {"type": "layers", "diff_ids": ["sha256:" + hashlib.sha256(layer).hexdigest()]}}).encode()
    manifest = json.dumps([{"Config": "config.json", "RepoTags": [f"fixture/{name}:1"], "Layers": ["layer.tar"]}]).encode()
    with tarfile.open(out / f"{name}.tar", "w") as tf:
        for n, d in (("manifest.json", manifest), ("config.json", cfg), ("layer.tar", layer)):
            ti = tarfile.TarInfo(n); ti.size = len(d); tf.addfile(ti, io.BytesIO(d))

def jar(entries):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for n, d in entries.items(): z.writestr(n, d)
    return b.getvalue()

def mvn(g, a, v):
    return {"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n",
            f"META-INF/maven/{g}/{a}/pom.properties": f"groupId={g}\nartifactId={a}\nversion={v}\n"}

OS = {"etc/os-release": 'ID=debian\nVERSION_ID="12"\n', "etc/debian_version": "12\n",
      "var/lib/dpkg/status": "Package: openssl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.1.0-1\n\n"}
log4j = jar(mvn("org.apache.logging.log4j", "log4j-core", "2.14.1"))
war = jar({**mvn("com.example", "web", "1.0"), "WEB-INF/lib/log4j-core-2.14.1.jar": log4j})
tgz = gzip.compress(tar({"inner/log4j-core-2.14.1.jar": log4j}))

image("paths", {**OS,
    "app/node_modules/lodash/package.json": '{"name":"lodash","version":"4.17.15"}',
    "app/node_modules/@babel/traverse/package.json": '{"name":"@babel/traverse","version":"7.0.0"}',
    "usr/lib/python3/site-packages/PyYAML-5.3.dist-info/METADATA": "Metadata-Version: 2.1\nName: PyYAML\nVersion: 5.3\n",
    "usr/lib/ruby/gems/3.0.0/specifications/rack-2.0.1.gemspec":
        'Gem::Specification.new do |s|\n  s.name = "rack".freeze\n  s.version = "2.0.1"\nend\n',
    "app/vendor/composer/installed.json": '{"packages":[{"name":"guzzlehttp/guzzle","version":"6.0.0","type":"library"}]}',
    "app/dotnet/app.deps.json": json.dumps({"runtimeTarget": {"name": ".NETCoreApp,Version=v8.0"},
        "targets": {".NETCoreApp,Version=v8.0": {"app/1.0.0": {"dependencies": {"Newtonsoft.Json": "12.0.1"}, "runtime": {"app.dll": {}}},
                    "Newtonsoft.Json/12.0.1": {"runtime": {"lib/netstandard2.0/Newtonsoft.Json.dll": {}}}}},
        "libraries": {"app/1.0.0": {"type": "project"}, "Newtonsoft.Json/12.0.1": {"type": "package", "sha512": ""}}}),
    "app/app.war": war,
    "app/bundle.zip": jar({"lib/log4j-core-2.14.1.jar": log4j}),
    "app/bundle.tar.gz": tgz,
    "usr/local/bin/app": gobin,
})

image("lockfiles", {**OS,
    "app/package-lock.json": '{"name":"x","lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.15"}}}',
    "app/yarn.lock": 'lodash@^4.17.15:\n  version "4.17.15"\n',
    "app/requirements.txt": "PyYAML==5.3\n",
    "app/poetry.lock": '[[package]]\nname = "pyyaml"\nversion = "5.3"\n',
    "app/Gemfile.lock": "GEM\n  specs:\n    rack (2.0.1)\n",
    "app/Cargo.lock": '[[package]]\nname = "smallvec"\nversion = "1.0.0"\n',
    "app/go.mod": "module x\nrequire golang.org/x/net v0.1.0\n",
    "app/composer.lock": '{"packages":[{"name":"guzzlehttp/guzzle","version":"6.0.0"}]}',
    "app/pom.xml": "<project><groupId>x</groupId><artifactId>y</artifactId><version>1</version></project>",
})

# Each of these is one damaged file beside a healthy OS, so any report names it.
junk = b"\x00\x01\x02 this is not what the name says \xff\xfe"
DAMAGED = {
    "npm-package-json": ("app/node_modules/broken/package.json", '{"name":"broken","version":'),
    "python-metadata": ("usr/lib/python3/site-packages/x-1.0.dist-info/METADATA", junk),
    "gemspec": ("usr/lib/ruby/gems/3.0.0/specifications/x-1.0.gemspec", junk),
    "composer-installed": ("app/vendor/composer/installed.json", '{"packages":['),
    "dotnet-deps": ("app/app.deps.json", '{"targets":'),
    "dpkg-status": ("var/lib/dpkg/status", junk),
    "apk-db": ("lib/apk/db/installed", junk),
    "rpm-db-sqlite": ("var/lib/rpm/rpmdb.sqlite", junk),
    "rpm-db-bdb": ("var/lib/rpm/Packages", junk),
    "alpm-db": ("var/lib/pacman/local/x-1.0-1/desc", junk),
    "jar-truncated": ("app/broken.jar", log4j[: len(log4j) // 2]),
    "jar-not-zip": ("app/notzip.jar", junk),
    "war-inner-truncated": ("app/outer.war", jar({**mvn("com.example", "web", "1.0"), "WEB-INF/lib/inner.jar": log4j[:60]})),
    "zip-truncated": ("app/broken.zip", jar({"lib/a.jar": log4j})[:80]),
    "targz-truncated": ("app/broken.tar.gz", tgz[: len(tgz) // 2]),
    "go-binary-truncated": ("usr/local/bin/app", gobin[: len(gobin) // 3]),
}
enc = bytearray(jar(mvn("com.example", "enc", "1.0")))
for sig, off in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):   # set the "encrypted" flag on every entry
    i = enc.find(sig)
    while i >= 0:
        enc[i + off] |= 1; i = enc.find(sig, i + 4)
DAMAGED["jar-encrypted"] = ("app/encrypted.jar", bytes(enc))
for name, (path, data) in DAMAGED.items():
    image("bad-" + name, {**OS, path: data})
image("healthy", OS)

# A jar with no pom.properties: its identity can only come from a digest lookup or its name.
image("nopom", {**OS, "app/mystery-lib.jar": jar({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n", "a/B.class": b"\xca\xfe\xba\xbe"})})
