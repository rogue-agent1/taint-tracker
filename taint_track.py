#!/usr/bin/env python3
"""taint_track - Information flow taint analysis."""
import argparse
from collections import defaultdict

class TaintAnalyzer:
    def __init__(self):
        self.vars={};self.violations=[];self.sanitizers=set()
    def source(self,name): self.vars[name]={"taint":True,"origin":"input"}
    def sanitizer(self,fn): self.sanitizers.add(fn)
    def assign(self,dest,src):
        sv=self.vars.get(src,{"taint":False,"origin":None})
        self.vars[dest]=dict(sv)
    def call(self,dest,fn,args):
        if fn in self.sanitizers:
            self.vars[dest]={"taint":False,"origin":f"sanitized({fn})"}; return
        tainted=any(self.vars.get(a,{}).get("taint") for a in args)
        self.vars[dest]={"taint":tainted,"origin":f"call({fn})"}
    def sink(self,fn,args):
        for a in args:
            v=self.vars.get(a,{"taint":False})
            if v["taint"]:
                self.violations.append({"sink":fn,"var":a,"origin":v.get("origin")})

def main():
    p=argparse.ArgumentParser(description="Taint analysis");args=p.parse_args()
    ta=TaintAnalyzer()
    ta.source("user_input"); ta.source("cookie")
    ta.sanitizer("escape_html"); ta.sanitizer("parameterize")
    ta.assign("name","user_input")
    ta.call("query","concat",["name"])
    ta.sink("sql_exec",["query"])
    ta.call("safe","escape_html",["user_input"])
    ta.sink("render",["safe"])
    ta.assign("token","cookie")
    ta.sink("log",["token"])
    print("Taint Analysis Results:\n")
    for v in ta.violations:
        print(f"  VIOLATION: {v['sink']}({v['var']}) <- {v['origin']}")
    safe=3-len(ta.violations)
    print(f"\n{len(ta.violations)} violations, {safe} safe sinks")

if __name__=="__main__":
    main()
