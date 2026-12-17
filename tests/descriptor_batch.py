"""Replay saved descriptor fixtures with an independently generated Rust candidate."""
from pathlib import Path
import tempfile,sys,shutil,json
from concurrent.futures import ThreadPoolExecutor
from decomp_rust.cli import Project,initialize
from decomp_rust.family_selection import descriptor_source

p=Project(Path(sys.argv[1]))
with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)
    initialize(root,p.image)
    trial=Project(root)
    (root/'fixtures').mkdir()
    names=[]
    for f in (p.root/'fixtures').glob('*.json'):
        spec=json.loads(f.read_text())
        if spec.get('expected')!='8 descriptor replays passed':continue
        release=Path('tooler/releases')/spec['profile_release']
        if not (root/release).exists():shutil.copytree(p.root/release,root/release)
        shutil.copy(f,root/'fixtures')
        names.append(f.stem)
    def verify(name):
        src=descriptor_source(trial,name,trial.custom(name))
        result=trial.verify(name,trial.revision(name),src)
        assert result['verdict']=='replay_passed',(name,result['detail'][-240:])
    with ThreadPoolExecutor(4) as pool:list(pool.map(verify,names))
    print(len(names),'descriptor sources passed',flush=True)
    if names:
        n=names[0]
        src=descriptor_source(trial,n,trial.custom(n))
        for bad in [src.replace('        0,','        1,',1),src.replace('fields);','[0; 6]);')]:
            assert bad!=src and trial.verify(n,trial.revision(n),bad)['verdict']=='replay_failed'
        print('Wrong argument and final fields rejected')
