"""Essai de l'autorité et du SDK dans trois processus hôtes avec PCAP indépendant."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import socket
import subprocess
from pair_tcp import Pair
from relire_tcp import verify

def run(binary,folder,family):
    folder.mkdir(parents=True,exist_ok=False)
    with ExitStack() as stack:
        def channel():
            a,b=socket.socketpair()
            return stack.enter_context(a),stack.enter_context(b)
        a,sa=channel();b,sb=channel();peer,wire=channel()
        witness=Pair(peer,folder,f"tcp{family}")
        def launch(role,ends,extras=()):
            fds=tuple(s.fileno() for s in ends)
            p=subprocess.Popen([binary,role,*map(str,fds),*extras],pass_fds=fds,stdout=subprocess.PIPE,text=True)
            def cleanup():
                if p.poll() is None:p.kill()
                p.wait()
            stack.callback(cleanup)
            for s in ends:s.close()
            return p
        service=launch("service",(sa,sb,wire))
        active=launch("active",(a,),(str(family),))
        passive=launch("passive",(b,),("6" if family==4 else "4",))
        witness.thread.start()
        for proc in (active,passive,service):
            output,_=proc.communicate(timeout=40)
            if proc.returncode:raise RuntimeError(f"processus {proc.args[1]}: {proc.returncode}")
            if output: (folder/"service.txt").write_text(output)
        witness.thread.join(3)
        if witness.thread.is_alive() or witness.error:raise ValueError(witness.error)
        result=verify(folder/"pair.pcap.gz")
        (folder/"relecture.json").write_text(json.dumps(result,indent=2)+"\n")
        print(f"IPv{family} active",result)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("executable",type=Path);p.add_argument("sortie",type=Path)
    a=p.parse_args()
    for v in (4,6):run(a.executable,a.sortie/f"tcp{v}",v)
