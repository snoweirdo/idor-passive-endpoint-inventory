#!/usr/bin/env python3
"""Offline, passive inventory importer for Burp XML and HAR exports."""
import base64, csv, io, json, re, sqlite3, urllib.parse, xml.etree.ElementTree as ET
import os
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT=Path(__file__).resolve().parent
DB=ROOT/"inventory.sqlite3"

HOST = "0.0.0.0"
PORT = int(os.environ.get("PORT", 8766))
MAX_UPLOAD=30*1024*1024
SCHEMA="""
CREATE TABLE IF NOT EXISTS imports(id INTEGER PRIMARY KEY,filename TEXT,source_type TEXT,imported_at TEXT,record_count INTEGER);
CREATE TABLE IF NOT EXISTS requests(id INTEGER PRIMARY KEY,import_id INTEGER,host TEXT,method TEXT,route TEXT,status INTEGER,query_keys TEXT,body_keys TEXT,identity TEXT,content_type TEXT,observed_at TEXT,FOREIGN KEY(import_id) REFERENCES imports(id));
CREATE INDEX IF NOT EXISTS idx_route ON requests(host,method,route);
"""
def connect():
    c=sqlite3.connect(DB); c.row_factory=sqlite3.Row; c.execute("PRAGMA foreign_keys=ON"); return c
def init():
    with connect() as c: c.executescript(SCHEMA)
def route_pattern(path):
    p=urllib.parse.unquote(path or "/")
    p=re.sub(r"(?i)(?<=/)[0-9a-f]{8}-[0-9a-f-]{27,}(?=/|$)","{uuid}",p)
    p=re.sub(r"(?<=/)\d+(?=/|$)","{id}",p)
    p=re.sub(r"(?i)(?<=/)[0-9a-f]{16,}(?=/|$)","{token}",p)
    return re.sub(r"/+","/",p) or "/"
def json_keys(raw):
    try: obj=json.loads(raw.decode("utf-8","replace"))
    except Exception: return []
    out=set()
    def walk(x,prefix=""):
        if isinstance(x,dict):
            for k,v in x.items():
                k=str(k)[:100]; out.add((prefix+k)[:150]); walk(v,prefix+k+".")
        elif isinstance(x,list):
            for v in x[:20]: walk(v,prefix)
    walk(obj); return sorted(out)[:100]
def body_keys(body,ct):
    if not body:return []
    ct=(ct or "").lower()
    if "json" in ct or body.lstrip().startswith((b"{",b"[")): return json_keys(body)
    if "x-www-form-urlencoded" in ct:
        return sorted({k[:100] for k,_ in urllib.parse.parse_qsl(body.decode("utf-8","replace"),keep_blank_values=True)})[:100]
    if "multipart/form-data" in ct:
        return sorted({m.group(1).decode("utf-8","replace")[:100] for m in re.finditer(rb'name="([^"]+)"',body[:2000000])})[:100]
    return []
def parse_raw(raw):
    head,_,body=raw.partition(b"\r\n\r\n")
    if not body and b"\n\n" in raw: head,_,body=raw.partition(b"\n\n")
    lines=head.decode("iso-8859-1","replace").replace("\r","").split("\n")
    bits=lines[0].split() if lines else []
    if len(bits)<2:return None
    method,target=bits[0].upper(),bits[1]
    headers={}
    for line in lines[1:]:
        if ":" in line:
            k,v=line.split(":",1);headers[k.strip().lower()]=v.strip()
    u=urllib.parse.urlsplit(target)
    host=(u.netloc or headers.get("host","")).lower()
    if not host:return None
    path=u.path or (target.split("?",1)[0] if target.startswith("/") else "/")
    qkeys=sorted({k[:100] for k,_ in urllib.parse.parse_qsl(u.query,keep_blank_values=True)})[:100]
    ct=headers.get("content-type","")
    return dict(host=host[:255],method=method[:16],route=route_pattern(path)[:2048],
                query_keys=qkeys,body_keys=body_keys(body,ct),identity=headers.get("x-idor-context","")[:128],
                content_type=ct[:200])
def parse_xml(data):
    root=ET.fromstring(data); out=[]
    for item in root.findall(".//item"):
        n=item.find("request")
        if n is None or not (n.text or "").strip():continue
        raw=n.text.strip()
        try: raw=base64.b64decode(raw) if n.attrib.get("base64","").lower()=="true" else raw.encode("iso-8859-1","replace")
        except Exception:continue
        r=parse_raw(raw)
        if not r:continue
        try:r["status"]=int(item.findtext("status") or item.findtext("responseStatus") or "")
        except Exception:r["status"]=None
        r["observed_at"]=item.findtext("time") or ""
        if r["host"]:out.append(r)
    return out
def parse_har(data):
    doc=json.loads(data.decode("utf-8-sig"));out=[]
    for e in doc.get("log",{}).get("entries",[]):
        req=e.get("request") or {};u=urllib.parse.urlsplit(req.get("url",""))
        if not u.hostname:continue
        hs={str(h.get("name","")).lower():str(h.get("value","")) for h in req.get("headers",[])}
        q=sorted({str(x.get("name",""))[:100] for x in req.get("queryString",[]) if x.get("name")})[:100]
        post=req.get("postData") or {};ct=str(post.get("mimeType","") or hs.get("content-type",""))
        bkeys={str(x["name"])[:100] for x in post.get("params",[]) if x.get("name")}
        if post.get("text") and not bkeys:bkeys.update(body_keys(post["text"].encode(),ct))
        try:status=int((e.get("response") or {}).get("status"))
        except Exception:status=None
        out.append(dict(host=u.netloc.lower()[:255],method=str(req.get("method","GET")).upper()[:16],
            route=route_pattern(u.path)[:2048],query_keys=q,body_keys=sorted(bkeys)[:100],
            identity=hs.get("x-idor-context","")[:128],content_type=ct[:200],status=status,
            observed_at=e.get("startedDateTime","")))
    return out
def save_import(filename,source,records,replace_existing=False):
    with connect() as c:
        if replace_existing:
            c.execute("DELETE FROM requests")
        cur=c.execute("INSERT INTO imports(filename,source_type,imported_at,record_count) VALUES(?,?,?,?)",
          (filename[:255],source,datetime.now(timezone.utc).isoformat(),len(records)))
        iid=cur.lastrowid
        c.executemany("""INSERT INTO requests(import_id,host,method,route,status,query_keys,body_keys,identity,content_type,observed_at)
          VALUES(?,?,?,?,?,?,?,?,?,?)""",[(iid,r["host"],r["method"],r["route"],r.get("status"),json.dumps(r["query_keys"]),
          json.dumps(r["body_keys"]),r.get("identity",""),r.get("content_type",""),r.get("observed_at","")) for r in records])
    return iid
def get_inventory(f):
    clauses=[];args=[]
    for k,col in (("host","host"),("method","method"),("identity","identity")):
        if f.get(k,"").strip():clauses.append(col+" LIKE ?");args.append("%"+f[k].strip()+"%")
    if f.get("q","").strip():clauses.append("(host LIKE ? OR route LIKE ?)");args += ["%"+f["q"].strip()+"%"]*2
    where=(" WHERE "+" AND ".join(clauses)) if clauses else ""
    sql=f"""SELECT host,method,route,identity,content_type,COUNT(*) observations,
      GROUP_CONCAT(DISTINCT status) statuses,MAX(observed_at) last_seen,
      GROUP_CONCAT(DISTINCT query_keys) qj,GROUP_CONCAT(DISTINCT body_keys) bj
      FROM requests{where} GROUP BY host,method,route,identity,content_type ORDER BY host,route,method"""
    with connect() as c:
        rows=[dict(x) for x in c.execute(sql,args)]
        totals={"requests":c.execute("SELECT COUNT(*) FROM requests").fetchone()[0],
          "routes":c.execute("SELECT COUNT(*) FROM (SELECT host,method,route FROM requests GROUP BY host,method,route)").fetchone()[0],
          "hosts":c.execute("SELECT COUNT(DISTINCT host) FROM requests").fetchone()[0],
          "imports":c.execute("SELECT COUNT(*) FROM imports").fetchone()[0]}
    for r in rows:
        for col,src in (("query_keys","qj"),("body_keys","bj")):
            vals=set()
            raw = r.pop(src) or ""
            if raw:
                try:
                    groups = json.loads("[" + raw.replace("],[", ",") + "]")
                    for group in groups:
                        if isinstance(group, list): vals.update(group)
                except Exception: pass
            r[col]=sorted(vals)
    return {"totals":totals,"rows":rows}
OBJECT_KEY_RE = re.compile(r"^(?:(?P<snake>[a-z][a-z0-9]*(?:_[a-z0-9]+)*)_(?:id|uuid)|(?P<camel>[a-z][A-Za-z0-9]*?)(?:Id|UUID))$", re.I)
GENERIC_ID_KEYS = {"id", "uuid", "object_id", "objectid"}
IGNORED_RESOURCE_SEGMENTS = {"api", "v1", "v2", "v3", "v4", "graphql", "rest"}

def resource_from_key(key):
    key = str(key or "").strip().split(".")[-1]
    low = key.lower()
    if low in GENERIC_ID_KEYS:
        return "generic"
    m = OBJECT_KEY_RE.match(key)
    if not m:
        return None
    value = m.group("snake") or m.group("camel")
    return value.lower().strip("_-") or "generic"

def detect_object_ids(route, query_keys, body_keys):
    found=[]
    parts=[x for x in (route or "").split("/") if x]
    for i, part in enumerate(parts):
        if part in ("{id}", "{uuid}", "{token}"):
            resource = "generic"
            if i > 0:
                candidate=parts[i-1].strip("{}-").lower()
                if candidate and candidate not in IGNORED_RESOURCE_SEGMENTS and not candidate.startswith("{"):
                    resource=candidate.rstrip("s") if candidate.endswith("s") and len(candidate)>3 else candidate
            found.append({"name":part,"resource":resource,"source":"path","confidence":"medium" if resource=="generic" else "high"})
    for source, keys in (("query",query_keys or []),("body",body_keys or [])):
        for key in keys:
            resource=resource_from_key(key)
            if resource:
                found.append({"name":str(key),"resource":resource,"source":source,"confidence":"low" if resource=="generic" else "high"})
    # Deduplicate identical parameter observations while retaining source distinctions.
    seen=set(); out=[]
    for item in found:
        sig=(item["name"],item["resource"],item["source"])
        if sig not in seen: seen.add(sig);out.append(item)
    return out

def resource_root(route):
    parts=[x for x in (route or "").split("/") if x]
    parts=[x for x in parts if x.lower() not in IGNORED_RESOURCE_SEGMENTS]
    if not parts:return "other"
    first=parts[0]
    if first.startswith("{"):return "other"
    return first.rstrip("s") if first.endswith("s") and len(first)>3 else first

def analyze_inventory():
    rows=get_inventory({})["rows"]
    resources={}
    for row in rows:
        ids=detect_object_ids(row["route"],row["query_keys"],row["body_keys"])
        root=resource_root(row["route"])
        key=(row["host"],root)
        group=resources.setdefault(key,{"host":row["host"],"resource":root,"endpoints":[],"identities":set(),"identifier_names":set()})
        endpoint={"method":row["method"],"route":row["route"],"identifiers":ids,"statuses":row["statuses"],"observations":row["observations"],"identity":row["identity"]}
        group["endpoints"].append(endpoint)
        if row["identity"]:group["identities"].add(row["identity"])
        for item in ids:group["identifier_names"].add(item["name"])
    workflows=[]
    for group in resources.values():
        eps=group["endpoints"]
        # Prefer routes that form a collection -> item -> nested-resource progression.
        eps.sort(key=lambda e:(e["route"].count("/"),e["route"],e["method"]))
        workflows.append({"host":group["host"],"resource":group["resource"],"endpoints":eps,
            "identities":sorted(group["identities"]),"identifier_names":sorted(group["identifier_names"])})
    workflows.sort(key=lambda x:(x["host"],x["resource"]))

    priorities=[]
    for row in rows:
        ids=detect_object_ids(row["route"],row["query_keys"],row["body_keys"])
        specific=[x for x in ids if x["resource"]!="generic"]
        path_ids=[x for x in ids if x["source"]=="path"]
        score=0
        reasons=[]
        if specific: score+=30; reasons.append("resource-specific identifier name")
        if path_ids: score+=20; reasons.append("identifier-shaped path segment")
        if row["method"] in ("PUT","PATCH","DELETE") and ids:
            score+=20; reasons.append("mutation method combined with an identifier")
        if row["method"]=="POST" and ids:
            score+=10; reasons.append("POST request includes an identifier")
        if row["route"].count("/")>=4 and path_ids:
            score+=10; reasons.append("nested resource path")
        # Multiple identities are calculated across all observations of this route.
        matching=[x for x in rows if x["host"]==row["host"] and x["route"]==row["route"] and x["identity"]]
        identity_count=len({x["identity"] for x in matching})
        if identity_count>=2: score+=20; reasons.append("observed under multiple identity markers")
        if not ids:
            signal="Weak"
            note="No object-identifier pattern was detected in this route or its parameter names. Collection-level authorization issues can still exist."
        elif score>=60:
            signal="Strong"
            note="Several structural signals make this endpoint worth reviewing first; this is not evidence of an IDOR."
        else:
            signal="Moderate"
            note="An identifier pattern was found, but the available metadata provides limited authorization context."
        priorities.append({"host":row["host"],"method":row["method"],"route":row["route"],"identity":row["identity"],
            "signal":signal,"score":min(score,100),"reasons":reasons,"note":note,"identifiers":ids})
    rank={"Strong":0,"Moderate":1,"Weak":2}
    priorities.sort(key=lambda x:(rank[x["signal"]],-x["score"],x["host"],x["route"]))
    return {"workflows":workflows,"priorities":priorities,
        "summary":{"resources":len(workflows),"strong":sum(x["signal"]=="Strong" for x in priorities),
        "moderate":sum(x["signal"]=="Moderate" for x in priorities),"weak":sum(x["signal"]=="Weak" for x in priorities)}}

def import_history():
    with connect() as c:return [dict(x) for x in c.execute("SELECT * FROM imports ORDER BY id DESC")]
class H(BaseHTTPRequestHandler):
    def log_message(self,fmt,*args): print("[inventory] "+(fmt%args).split(" ")[0])
    def send_data(self,status,data,ct):
        self.send_response(status);self.send_header("Content-Type",ct);self.send_header("Content-Length",str(len(data)))
        self.send_header("X-Content-Type-Options","nosniff");self.send_header("Cache-Control","no-store");self.end_headers()
        try:self.wfile.write(data)
        except (BrokenPipeError,ConnectionResetError):pass
    def js(self,status,obj):self.send_data(status,json.dumps(obj).encode(),"application/json; charset=utf-8")
    def do_GET(self):
        u=urllib.parse.urlsplit(self.path)
        if u.path=="/":return self.send_data(200,(ROOT/"static/index.html").read_bytes(),"text/html; charset=utf-8")
        if u.path=="/api/health":return self.js(200,{"ok":True,"mode":"offline-import-only"})
        if u.path=="/api/inventory":return self.js(200,get_inventory(dict(urllib.parse.parse_qsl(u.query))))
        if u.path=="/api/imports":return self.js(200,{"imports":import_history()})
        if u.path=="/api/analysis":return self.js(200,analyze_inventory())
        if u.path=="/api/export.csv":
            out=io.StringIO();fields=["host","method","route","identity","statuses","observations","query_keys","body_keys","content_type","last_seen"]
            w=csv.DictWriter(out,fieldnames=fields);w.writeheader()
            for r in get_inventory({})["rows"]:
                r["query_keys"]=", ".join(r["query_keys"]);r["body_keys"]=", ".join(r["body_keys"]);w.writerow(r)
            return self.send_data(200,out.getvalue().encode(),"text/csv; charset=utf-8")
        return self.js(404,{"error":"not found"})
    def do_POST(self):
        endpoint=urllib.parse.urlsplit(self.path).path
        if endpoint=="/api/clear":
            with connect() as c:c.execute("DELETE FROM requests")
            return self.js(200,{"ok":True,"message":"Requests cleared. Import history was kept."})
        if endpoint!="/api/import":return self.js(404,{"error":"not found"})
        try:n=int(self.headers.get("Content-Length","0"))
        except ValueError:return self.js(400,{"error":"bad content length"})
        if n<1 or n>MAX_UPLOAD:return self.js(413,{"error":"file must be 1 byte to 30 MB"})
        m=re.search(r'boundary=(?:"([^"]+)"|([^;]+))',self.headers.get("Content-Type",""))
        if not m:return self.js(400,{"error":"expected multipart upload"})
        raw=self.rfile.read(n);boundary=b"--"+(m.group(1) or m.group(2)).encode()
        replace_existing=b'name="replace_existing"\r\n\r\n1' in raw
        fname=None;payload=None
        for part in raw.split(boundary):
            if b"\r\n\r\n" not in part:continue
            h,p=part.split(b"\r\n\r\n",1);s=h.decode("utf8","replace");fm=re.search(r'filename="([^"]+)"',s)
            if fm:fname=Path(fm.group(1)).name;payload=p.rsplit(b"\r\n",1)[0];break
        if payload is None:return self.js(400,{"error":"no uploaded file"})
        try:
            if fname.lower().endswith(".har") or b'"log"' in payload[:1000]:records,src=parse_har(payload),"HAR"
            elif fname.lower().endswith(".xml") or b"<items" in payload[:1000] or payload.lstrip().startswith(b"<?xml"):records,src=parse_xml(payload),"Burp XML"
            else:return self.js(400,{"error":"upload .xml or .har"})
            iid=save_import(fname,src,records,replace_existing=replace_existing)
            return self.js(200,{"ok":True,"import_id":iid,"source":src,"records":len(records),"replaced":replace_existing})
        except ET.ParseError:return self.js(400,{"error":"invalid Burp XML"})
        except (json.JSONDecodeError,UnicodeDecodeError):return self.js(400,{"error":"invalid HAR/JSON"})
        except Exception as e:return self.js(500,{"error":"import failed: "+type(e).__name__})
def main():
    init();print(f"Passive Endpoint Inventory: http://{HOST}:{PORT}");print("Offline import only; no target requests are sent.");print("Database:",DB)
    ThreadingHTTPServer((HOST,PORT),H).serve_forever()
if __name__=="__main__":main()
