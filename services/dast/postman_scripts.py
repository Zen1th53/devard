"""Bounded, IO-free JavaScript hooks. Only JSON state crosses the engine boundary."""

import json
import re

BOOTSTRAP = r"""
const __state = JSON.parse(__input);
const __vars = Object.assign(Object.create(null), __state.variables);
const __checks = [];
const __store = Object.freeze({get:k=>__vars[k],set:(k,v)=>{__vars[k]=v;},unset:k=>{delete __vars[k];},has:k=>Object.hasOwn(__vars,k),toObject:()=>({...__vars}),replaceIn:s=>s.replace(/\{\{([A-Za-z_][A-Za-z0-9_]*)\}\}/g,(_,k)=>String(__vars[k]??''))});
function __expect(actual) {
 const x = {};
 for (const k of ['to','be','have','and','that','is','deep']) Object.defineProperty(x,k,{get:()=>x});
 x.equal=x.eql=(v)=>{if(JSON.stringify(actual)!==JSON.stringify(v))throw Error('assertion');return x;};
 x.include=x.contain=(v)=>{if(!actual?.includes?.(v))throw Error('assertion');return x;};
 x.property=function(k,v){if(actual==null||!Object.hasOwn(actual,k)||(arguments.length>1&&actual[k]!==v))throw Error('assertion');return __expect(actual[k]);};
 x.a=x.an=(t)=>{if((Array.isArray(actual)?'array':typeof actual)!==t)throw Error('assertion');return x;};
 for (const [k,p] of Object.entries({true:()=>actual===true,false:()=>actual===false,ok:()=>!!actual,exist:()=>actual!==undefined&&actual!==null}))Object.defineProperty(x,k,{get:()=>{if(!p())throw Error('assertion');return x;}});
 return x;
}
const __response = __state.response;
const pm = Object.freeze({variables:__store,environment:__store,collectionVariables:__store,globals:__store,
 expect:__expect,test:(name,fn)=>{try{const r=fn();if(r&&typeof r.then==='function')throw Error('async unsupported');__checks.push(true);}catch(_){__checks.push(false);}},
 response:__response ? Object.freeze({code:__response.status,json:()=>JSON.parse(__response.body),text:()=>__response.body,
 headers:Object.freeze({get:k=>__response.headers.find(([n])=>n.toLowerCase()===k.toLowerCase())?.[1]}),
 to:{have:{status:n=>{if(__response.status!==n)throw Error('status');}}}}):undefined});
const console=Object.freeze({log:()=>{},warn:()=>{},error:()=>{}});
"""


def run(scripts, variables, response=None):
    import quickjs

    if (
        not isinstance(scripts, list)
        or len(scripts) > 20
        or any(not isinstance(s, str) for s in scripts)
        or sum(len(s.encode()) for s in scripts) > 65536
    ):
        raise ValueError("script_limit")
    if any(re.search(r"\b(async|Promise|setTimeout|setInterval)\b", code) for code in scripts):
        raise ValueError("script_async_unsupported")
    state = json.dumps({"variables": variables, "response": response}, allow_nan=False)
    if len(state.encode()) > 2 * 1024 * 1024:
        raise ValueError("script_input_limit")
    ctx = quickjs.Context()
    ctx.set_memory_limit(16 * 1024 * 1024)
    ctx.set_max_stack_size(256 * 1024)
    ctx.set_time_limit(0.1)
    ctx.set("__input", state)
    try:
        ctx.eval(BOOTSTRAP)
        for script in scripts:
            ctx.eval('(function(){"use strict";\n' + script + "\n})();")
        raw = ctx.eval("JSON.stringify({variables:__vars,checks:__checks})")
        if not isinstance(raw, str) or len(raw.encode()) > 65536:
            raise ValueError("script_output_limit")
        result = json.loads(raw)
        if len(result["variables"]) > 100 or any(
            not isinstance(k, str) or len(k) > 64 for k in result["variables"]
        ):
            raise ValueError("script_output_limit")
        if len(result["checks"]) > 100 or not all(result["checks"]):
            raise ValueError("script_assertion_failed")
        return result["variables"]
    except quickjs.JSException:
        raise ValueError("script_failed") from None
