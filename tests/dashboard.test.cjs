// Run the embedded client against a small in-memory document and synthetic API.
const {test} = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const path = require("node:path");
const asset = name => fs.readFileSync(path.join(__dirname,"..","dashboard",name),"utf8");
const html = asset("index.html");
const script = new vm.Script(asset("app.js"), {filename:"dashboard/app.js"});

class Element {
  constructor() {
    this.children = [];
    this.dataset = {};
    this.attributes = {};
    this.classList = {toggle: () => true};
  }
  set textContent(value) { this.children = []; this.valueText = String(value); }
  get textContent() { return this.valueText; }
  replaceChildren(...items) { this.children = items; }
  focus(){ this.focused=true; }
  append(...items) { this.children.push(...items); }
  setAttribute(key, value) { this.attributes[key] = value; }
  removeAttribute(key) { delete this.attributes[key]; }
}
async function fixture(options={},offline=false) {
  const ids = Object.fromEntries(Array.from(html.matchAll(/ id="([^"]+)"/g), m => [m[1],new Element()]));
  ids.filter.value = html.match(/id="filter"[^>]*>\s*<option value="([^"]+)"/)[1];
  const actions = Object.fromEntries(Array.from(html.matchAll(/data-action="([^"]+)"/g), m => {
    const item = new Element();
    item.dataset.action = m[1];
    return [m[1],item];
  }));
  const form = new Element();
  form.elements = {namedItem: () => ({focus(){}})};
  form.reset = () => { form.cleared = true; };
  const calls = [];
  const snapshot = {
    activity:[{at:1,event:"request_allowed",host:"ok.test"},{at:2,event:"request_blocked",host:"denied.test",blocked:true}],
    trend:[[1,1]], sessions:[], proxy:null, ca:false, days:null, pending:0,
    report:{version:"test",os:"test",events:2,allowed:1,blocked:1,scrubbed:0},
    keys:["SERVICE_TOKEN"],editors:[],grants:{},mode:"job",...options
  };
  const context = vm.createContext({
    offline,location:{hash:"#test-key"},history:{replaceState(){}},window:{scrollTo(){}},
    matchMedia:()=>({matches:false}), AbortSignal,
    document:{
      documentElement:new Element(),
      getElementById(id) { assert.ok(ids[id], "Missing element "+id); return ids[id]; },
      createElement:()=>new Element(), createElementNS:()=>new Element(),
      querySelector:sel=>sel==="form"?form:null,
      querySelectorAll:sel=>sel.includes("[data-action]")?Object.values(actions):[]
    },
    setInterval(){},confirm:()=>true,
    FormData:class {get(name){return name==="host"?form.host:"15";}},
    async fetch(url,opts) {
      assert.equal(opts.headers["X-Veil-Key"],"test-key");
      calls.push({url,body:opts.body});
      return {ok:!context.offline,status:context.offline?403:200,json:async()=>snapshot};
    }
  });
  script.runInContext(context);
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(ids.live.textContent,offline?"Disconnected":"Connected",ids.message.textContent);
  return {ids,actions,form,calls,context,snapshot};
}

test("dashboard draws traffic and filters blocked events",async()=>{
  const {ids,actions}=await fixture();
  assert.equal(ids.bars.children.length,2);
  assert.equal(ids.events.children.length,2);
  ids.filter.value="blocked";
  ids.filter.onchange();
  assert.equal(ids.events.children.length,1);
  assert.equal(ids.events.children[0].children[1].textContent,"denied.test");
  for(const name of ["restore","stop","renew","untrust","enable"]) assert.equal(actions[name].disabled,true);
  assert.equal(actions.verify.disabled,false);
  await actions.verify.onclick();
  assert.equal(ids.message.textContent,"Offline proxy check passed.");
});

test("reject malformed host locally and confirm exact temporary grant",async()=>{
  const {ids,form,calls}=await fixture();
  const submit = host=>{form.host=host;form.onsubmit({target:form,preventDefault(){}});};
  submit("https://invalid.test/path");
  assert.match(ids.message.textContent,/single host/);
  assert.equal(calls.length,1);
  submit("api.example.org");
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(calls[1].url,"/action");
  assert.deepEqual(JSON.parse(calls[1].body),{name:"allow",host:"api.example.org",minutes:15});
  assert.equal(form.cleared,true);
});

test("disconnect disables actions and recovery restores fresh data",async()=>{
  const {ids,context,actions,snapshot}=await fixture();
  context.offline=true;
  await vm.runInContext("refresh()",context);
  assert.equal(ids.live.textContent,"Disconnected");
  assert.equal(actions.start.disabled,true);
  context.offline=false;
  snapshot.trend=[[0,0]];
  snapshot.pending=1;
  await vm.runInContext("refresh()",context);
  assert.equal(ids.live.textContent,"Connected");
  assert.equal(actions.restore.disabled,false);
  assert.equal(ids.trend.hidden,true);
});

const posted=calls=>calls.filter(c=>c.url==="/action").map(c=>JSON.parse(c.body));

test("first run can be skipped without configuring an integration", async()=>{
  const {ids,calls}=await fixture({welcome:true});
  assert.equal(ids.welcome.hidden,false);
  assert.equal(ids.next.textContent,"Run offline checks");
  await ids.later.onclick();
  assert.equal(ids.welcome.hidden,true);
  assert.deepEqual(posted(calls),[{name:"finish"}]);
  ids.replay.onclick();
  assert.equal(ids.welcome.hidden,false);
});

test("default setup is an offline check and no app changes",async()=>{
  const {ids,calls}=await fixture({welcome:true,editors:[{name:"vscode",installed:true}]});
  await ids.next.onclick();
  assert.equal(ids.wizardContent.children.length,2);
  assert.equal(ids.wizardContent.children[0].children[0].checked,true);
  await ids.next.onclick();
  await ids.next.onclick();
  assert.deepEqual(posted(calls),[{name:"verify"},{name:"finish"}]);
});
test("configure one editor only after review with no login changes",async()=>{
  const {ids,calls}=await fixture({welcome:true,editors:[{name:"cursor",installed:true},{name:"vscode",installed:false}]});
  await ids.next.onclick();
  assert.equal(ids.wizardContent.children.length,2);
  ids.wizardContent.children[1].children[0].onchange();
  await ids.next.onclick();
  assert.equal(ids.next.textContent,"Enable for Cursor");
  assert.equal(ids.wizardContent.children[1].children[0].checked,false);
  assert.deepEqual(posted(calls),[{name:"verify"}]);
  ids.previous.onclick();
  assert.equal(ids.wizardContent.children[1].children[0].checked,true);
  await ids.next.onclick();
  await ids.next.onclick();
  assert.deepEqual(posted(calls)[1],{name:"editor_on",target:"cursor",login:false});
  assert.match(ids.wizardTitle.textContent,/Restart Cursor/);
  await ids.next.onclick();
  assert.equal(ids.welcome.hidden,true);
});
test("agent selection requires a choice and preserves existing wrappers",async()=>{
  const available={welcome:true,agents:["claude","codex"],wrappers:false};
  const {ids,calls}=await fixture(available);
  await ids.next.onclick();
  ids.wizardContent.children[1].children[0].onchange();
  await ids.next.onclick();
  await ids.next.onclick();
  assert.match(ids.wizardNote.textContent,/at least one/);
  let command=ids.wizardContent.children[1].children[0];
  command.checked=true;
  command.onchange();
  await ids.next.onclick();
  assert.deepEqual(posted(calls)[1],{name:"shell_on",agents:["codex"]});
  const existing=await fixture({...available,wrappers:true});
  await existing.ids.next.onclick();
  assert.equal(existing.ids.wizardContent.children.length,1);
});
test("unsuccessful offline check never advances to setup",async()=>{
  const {ids,context,calls}=await fixture({welcome:true});
  context.offline=true;
  await ids.next.onclick();
  assert.match(ids.wizardNote.textContent,/did not finish/);
  assert.equal(ids.next.disabled,false);
  assert.deepEqual(posted(calls),[{name:"verify"}]);
});

test("setup opens on the first successful connection after an outage",async()=>{
  const {ids,context}=await fixture({welcome:true},true);
  context.offline=false;
  await vm.runInContext("refresh()",context);
  assert.equal(ids.welcome.hidden,false);
  assert.equal(ids.next.textContent,"Run offline checks");
});
