from pathlib import Path
import base64, io, tarfile
root=Path(__file__).resolve().parent
b=io.BytesIO()
with tarfile.open(fileobj=b,mode="w:gz") as t:
    for name in ("wgpanel.py","index.html","wgpanel.service","configure.py"):
        data=(root/name).read_text(encoding="utf-8").encode()
        info=tarfile.TarInfo(name);info.size=len(data);info.mode=0o600
        t.addfile(info,io.BytesIO(data))
header=(root/"installer-header.sh").read_text(encoding="utf-8")
(root/"install.sh").write_text(header+"\n__PAYLOAD__\n"+base64.b64encode(b.getvalue()).decode()+"\n",encoding="utf-8",newline="\n")
print("Built install.sh")
