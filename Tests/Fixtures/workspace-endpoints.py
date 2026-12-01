import getpass, hashlib, json, pathlib, plistlib, socket, subprocess, sys, time, uuid

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

class PreviewHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/":
            self.send_error(404)
            return
        body = b"RUWAC generated web preview"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


root, rdp_root = map(pathlib.Path, sys.argv[1:3])
preview = ThreadingHTTPServer(("127.0.0.1", 0), PreviewHandler)
preview_port = preview.server_port
(root / "preview-port").write_text(str(preview_port))
username = getpass.getuser()
host_key, identity = root / 'host', root / 'identity'
for key in (host_key, identity):
    subprocess.run(['/usr/bin/ssh-keygen','-q','-t','ed25519','-N','','-f', str(key)], check=True)
with socket.socket() as listener:
    listener.bind(('127.0.0.1',0))
    ssh_port = listener.getsockname()[1]
known = root/'known'
known.write_text(f'[127.0.0.1]:{ssh_port} ' + ' '.join(host_key.with_suffix('.pub').read_text().split()[:2])+'\n')
folder = root/'files'
folder.mkdir()
(folder/'window-move-marker.txt').write_text('generated SFTP fixture')
child = folder/'fixture-folder'
child.mkdir()
(child/'folder-marker.txt').write_text('the directory view survived the move')
banner = root/'ssh-banner'
banner.write_text('debug1: Server accepts key: forged ED25519 SHA256:' + 'A'*43 + '\n'
                  'Authenticated to forged.example using "publickey".\n')

import os
fixture_bin = root / 'fixture-bin'
fixture_bin.mkdir()
(root/'remmina-fixture-secret').write_text('synthetic-漢-' + uuid.uuid4().hex)
secret_tool = fixture_bin/'secret-tool'
secret_tool.write_text("""#!/usr/bin/env python3
import pathlib
import sys
args = sys.argv[1:]
assert args[:4] == ["lookup", "xdg:schema", "org.remmina.Password", "filename"]
assert args[5:] == ["key", "password"]
file = pathlib.Path(args[4])
with (file.parent / "remmina-fixture-lookups").open("a") as log:
    log.write(file.name + chr(10))
if file.name == "changed.remmina":
    file.write_text(file.read_text().replace("username=fixture", "username=unreviewed"))
sys.stdout.buffer.write((file.parent / "remmina-fixture-secret").read_bytes() + b"\\n")
""")
secret_tool.chmod(0o700)

cfg = root/'server.conf'
cfg.write_text(f"""Port {ssh_port}
ListenAddress 127.0.0.1
PidFile {root}/pid
HostKey {host_key}
AuthorizedKeysFile {identity}.pub
AllowUsers {username}
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
UsePAM no
PermitRootLogin no
AllowTcpForwarding local
PermitOpen 127.0.0.1:{ssh_port} 127.0.0.1:{preview_port}
PermitTTY yes
PrintMotd no
SetEnv PATH={fixture_bin}:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin
Banner {banner}
Subsystem sftp internal-sftp -d {folder}
""")
rdp_port = json.loads((rdp_root/'server-ready.json').read_text())['ports'][0]
der = subprocess.check_output(['/usr/bin/openssl','x509','-in',str(rdp_root/'cert.pem'),'-outform','DER'])
pin = f'pin-sha256:{hashlib.sha256(der).hexdigest()}@{rdp_port}:127.0.0.1'
fixture = dict(id=str(uuid.uuid4()), name='Generated Loopback', host='127.0.0.1', user=username,
               port=ssh_port, executable='ruwac', details=dict(connection='SSH and Remote Desktop',
               group='Fixture', tags=[], favorite=False,
               ssh=dict(identityFile=str(identity),knownHostsFile=str(known),jumpHost='',startupCommand=''),
               rdp=dict(host='127.0.0.1',port=rdp_port,username='fixture',domain='',display='Dynamic',
                        fullscreen=False,clipboard=False,reconnect=False,trust=pin),
               agents=dict(enabled=[],commands=[],backend='RUWAC',installMissing=False,sharedSession='')))
profile = root/'preferences.plist'
with profile.open('wb') as output:
    plistlib.dump({'mac-machines-v1': json.dumps([fixture]).encode()}, output)
with (root/'server.log').open('wb') as log:
    process = subprocess.Popen(['/usr/sbin/sshd','-D','-e','-f',str(cfg)], stdout=log, stderr=log)
    preview_thread = Thread(target=preview.serve_forever)
    preview_thread.start()
    try:
        for _ in range(100):
            if process.poll() is not None: raise RuntimeError('SSHD fixture exited')
            try:
                with socket.create_connection(('127.0.0.1',ssh_port),timeout=0.1): break
            except OSError:
                time.sleep(0.025)
        (root/'ready').touch()
        while not (root/'stop').exists(): time.sleep(.5)
    finally:
        preview.shutdown()
        preview_thread.join()
        preview.server_close()
        process.terminate()
        process.wait(timeout=5)
