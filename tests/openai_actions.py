"""Offline OpenAI tool protocol, including follow-up turns and bad arguments."""
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import tempfile,json,os
from decomp_rust import providers

def runner_lines(start:int=1):
    return {"lines":[start]}

def test_patch(negative:str):
    return {"ok":True,"digest":"example"}

class Response:
    def __enter__(self):return self
    def __exit__(self,*args):pass
    def read(self,n):return self.data

turns=[]
def request(req,timeout):
    payload=json.loads(req.data)
    assert req.full_url=='https://api.openai.com/v1/responses'
    assert payload["tool_choice"]=="required" and not payload["parallel_tool_calls"]
    assert payload["tools"][0]["parameters"]["required"]==[]
    assert payload["tools"][1]["parameters"]["required"]==["negative"]
    i=len(turns)
    if i:
        assert payload['input'][-1]['call_id']==str(i-1)
        assert payload['input'][-1]['type']=='function_call_output'
    turns.append(i)
    name,args=('rust_test_patch',{'negative':'wrong'}) if i==5 else ('rust_runner_lines',{'start':1 if i%2 else 'bad'})
    call=dict(type='function_call',call_id=str(i),name=name,arguments=json.dumps(args))
    res=Response()
    res.data=json.dumps(dict(output=[call])).encode()
    return res

with tempfile.TemporaryDirectory() as tmp,patch.dict(os.environ,DECOMP_API_KEY='dummy',DECOMP_API_BASE_URL='https://api.openai.com/v1'),patch.object(providers,'methods',return_value={'rust_runner_lines':runner_lines,'rust_test_patch':test_patch}),patch.object(providers,'build_opener',return_value=SimpleNamespace(open=request)):
    providers.run(SimpleNamespace(root=Path(tmp)),dict(model='api:mock',role='tooler',name='tooler',effort='medium',prompt='mock',budget={}))
    assert len(turns)==6
    print('Native calls, tool responses and recovery passed')
