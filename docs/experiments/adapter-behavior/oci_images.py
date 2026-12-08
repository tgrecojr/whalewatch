"""A multi-layer OCI layout. Usage: oci_images.py OUT_DIR GO_BINARY [JAR_DIR]

Writes OUT_DIR/layout (gzip layers, as a registry would hold them) and
OUT_DIR/layers.json, which lists each layer's manifest digest and diff ID.
"""
import gzip, hashlib, io, json, pathlib, sys, tarfile, zipfile

out = pathlib.Path(sys.argv[1])
gobin = pathlib.Path(sys.argv[2]).read_bytes()
real_jars = sorted(pathlib.Path(sys.argv[3]).glob("*.jar")) if len(sys.argv) > 3 else []
blobs = out / "layout" / "blobs" / "sha256"
blobs.mkdir(parents=True, exist_ok=True)


def tar(files):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as tf:
        for path, data in files.items():
            data = data.encode() if isinstance(data, str) else data
            ti = tarfile.TarInfo(path)
            ti.size, ti.mode = len(data), 0o755 if "bin/" in path else 0o644
            tf.addfile(ti, io.BytesIO(data))
    return b.getvalue()


def zipped(entries):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for n, d in entries.items():
            z.writestr(n, d)
    return b.getvalue()


MANIFEST = {"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n"}


def props(g, a, v):
    return {f"META-INF/maven/{g}/{a}/pom.properties": f"groupId={g}\nartifactId={a}\nversion={v}\n"}


def jar(a, g="com.example", v="1.0"):
    return zipped({**MANIFEST, **props(g, a, v)})


OS = {
    "etc/os-release": 'ID=debian\nVERSION_ID="12"\n',
    "etc/debian_version": "12\n",
    "var/lib/dpkg/status": "Package: openssl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.1.0-1\n\n",
}
log4j = jar("log4j-core", "org.apache.logging.log4j", "2.14.1")
PKG = "Metadata-Version: 2.1\nName: {}\nVersion: {}\n"
GEM = 'Gem::Specification.new do |s|\n  s.name = "{}".freeze\n  s.version = "{}"\nend\n'
GEMS = "usr/lib/ruby/gems/3.0.0/specifications"
SITE = "usr/lib/python3/site-packages"

base = {**OS, "app/node_modules/lodash/package.json": '{"name":"lodash","version":"4.17.15"}',
        "app/node_modules/minimist/package.json": '{"name":"minimist","version":"1.2.0"}'}

apps = {
    f"{SITE}/PyYAML-5.3.dist-info/METADATA": PKG.format("PyYAML", "5.3"),
    f"{SITE}/Jinja2-2.10.egg-info/PKG-INFO": PKG.format("Jinja2", "2.10"),
    f"{SITE}/six-1.12.0.egg-info": PKG.format("six", "1.12.0"),
    f"{SITE}/requests-2.19.0-py3.9.egg": zipped({"EGG-INFO/PKG-INFO": PKG.format("requests", "2.19.0")}),
    f"{SITE}/urllib3-1.24-py3.9.egg/EGG-INFO/PKG-INFO": PKG.format("urllib3", "1.24"),
    f"{GEMS}/default/json-2.5.1.gemspec": GEM.format("json", "2.5.1"),
    f"{GEMS}/rack-2.0.1.gemspec": GEM.format("rack", "2.0.1"),
    "app/lib/log4j-core-2.14.1.jar": log4j,
    "app/app.war": zipped({**MANIFEST, **props("com.example", "web", "1.0"), "WEB-INF/lib/log4j-core-2.14.1.jar": log4j}),
    # an unpacked war
    "app/exploded/WEB-INF/lib/log4j-core-2.14.1.jar": log4j,
    "app/exploded/META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n",
    "app/exploded/META-INF/maven/com.example/exploded/pom.properties": "groupId=com.example\nartifactId=exploded\nversion=1.0\n",
    "app/exploded/WEB-INF/classes/A.class": b"\xca\xfe\xba\xbe",
    "app/vendor/composer/installed.json": '{"packages":[{"name":"guzzlehttp/guzzle","version":"6.0.0","type":"library"}]}',
    "app/dotnet/app.deps.json": json.dumps({
        "runtimeTarget": {"name": ".NETCoreApp,Version=v8.0"},
        "targets": {".NETCoreApp,Version=v8.0": {
            "app/1.0.0": {"dependencies": {"Newtonsoft.Json": "12.0.1"}, "runtime": {"app.dll": {}}},
            "Newtonsoft.Json/12.0.1": {"runtime": {"lib/netstandard2.0/Newtonsoft.Json.dll": {}}}}},
        "libraries": {"app/1.0.0": {"type": "project"}, "Newtonsoft.Json/12.0.1": {"type": "package", "sha512": ""}}}),
    "usr/local/bin/app": gobin,
    # healthy content in which there is nothing to find
    "app/healthy/text.zip": zipped({"readme.txt": "hello"}),
    "app/healthy/empty.zip": zipped({}),
    "app/healthy/text.tar.gz": gzip.compress(tar({"readme.txt": b"hello"})),
    "app/healthy/resources.jar": zipped({**MANIFEST, "messages.properties": "a=b\n"}),
    "app/healthy/script.sh": "#!/bin/sh\necho hello\n",
    # where a group can come from
    "app/meta/props-only.jar": jar("props-only", "org.props"),
    "app/meta/pomxml-only.jar": zipped({**MANIFEST, "META-INF/maven/org.xml/pomxml-only/pom.xml":
        "<project><groupId>org.xml</groupId><artifactId>pomxml-only</artifactId><version>1.0</version></project>"}),
    "app/meta/parent-group.jar": zipped({**MANIFEST, "META-INF/maven/org.parent/parent-group/pom.xml":
        "<project><parent><groupId>org.parent</groupId><artifactId>p</artifactId><version>9</version></parent>"
        "<artifactId>parent-group</artifactId><version>1.0</version></project>"}),
    "app/meta/manifest-only.jar": zipped({"META-INF/MANIFEST.MF":
        "Manifest-Version: 1.0\nBundle-SymbolicName: org.guessed.thing\nImplementation-Vendor-Id: org.vendorid\n"
        "Implementation-Title: manifest-only\nImplementation-Version: 1.0\n"}),
}
# one archive for each extension that might be treated as Java
for ext in "jar war ear par sar nar jpi hpi kar lpkg far rar aar zip JAR War".split():
    apps[f"app/ext/x-{ext}.{ext}"] = jar(f"ext-{ext}")
for path in real_jars:
    apps[f"app/real/{path.name}"] = path.read_bytes()

removed = {"app/node_modules/minimist/.wh.package.json": b""}


def put(data):
    digest = hashlib.sha256(data).hexdigest()
    (blobs / digest).write_bytes(data)
    return {"digest": "sha256:" + digest, "size": len(data)}


layers, diff_ids = [], []
for files in (base, apps, removed):
    raw = tar(files)
    diff_ids.append("sha256:" + hashlib.sha256(raw).hexdigest())
    layers.append({"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", **put(gzip.compress(raw, mtime=0))})
config = put(json.dumps({"architecture": "amd64", "os": "linux", "config": {},
                         "rootfs": {"type": "layers", "diff_ids": diff_ids}}).encode())
manifest = put(json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                           "config": {"mediaType": "application/vnd.oci.image.config.v1+json", **config},
                           "layers": layers}).encode())
(out / "layout" / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')
(out / "layout" / "index.json").write_text(json.dumps({"schemaVersion": 2, "manifests": [
    {"mediaType": "application/vnd.oci.image.manifest.v1+json", **manifest,
     "platform": {"architecture": "amd64", "os": "linux"}}]}))
(out / "layers.json").write_text(json.dumps(
    [{"manifest_digest": l["digest"], "diff_id": d} for l, d in zip(layers, diff_ids)], indent=1))
