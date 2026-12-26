"use strict";
const el = id => document.getElementById(id);
const all = selector => document.querySelectorAll(selector);
const text = (id, value) => { el(id).textContent = value; };
function stored(area, name, value) {
  try {
    if (value !== undefined) window[area].setItem(name, value);
    return window[area].getItem(name);
  } catch { return null; }
}
const key = location.hash.slice(1) || stored("sessionStorage", "veilKey");
if (location.hash) {
  stored("sessionStorage", "veilKey", key);
  history.replaceState(null, "", "/");
}
document.documentElement.classList.toggle("dark",
  (stored("localStorage", "theme") || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light")) === "dark");
el("theme").onclick = () => {
  const dark = document.documentElement.classList.toggle("dark");
  stored("localStorage", "theme", dark ? "dark" : "light");
};
all("[data-view]").forEach(button => button.onclick = () => {
  const view = button.dataset.view;
  all("section").forEach(section => { section.hidden = section.id !== view; });
  all("nav button").forEach(b => {
    if (view === b.dataset.view) b.setAttribute("aria-current", "page");
    else b.removeAttribute("aria-current");
  });
  window.scrollTo(0, 0);
});
function message(value, failed = false) {
  text("message", value);
  el("message").hidden = false;
  el("message").className = failed ? "warn" : "good";
}
function node(tag, value, cls = "") {
  const item = document.createElement(tag);
  item.textContent = value;
  item.className = cls;
  return item;
}
function row(id, name, status) {
  const line = node("div", "", "bar row");
  line.append(node("strong", name), node("p", status));
  el(id).append(line);
  return line;
}
let activity = [], lastBlocked = null, grantState, pending = false, loading = false, disconnected = false, sessionState;
let latest = null;
function controls() {
  const managed = latest?.editors.some(editor => editor.managed);
  const disabled = {
    shell_off: !latest?.wrappers,
    enable: !latest?.editors.some(editor => editor.installed),
    start: !!latest?.proxy, stop: !latest?.proxy,
    trust: latest?.ca, ca: latest?.days != null,
    renew: latest?.days == null || managed || latest?.proxy || latest?.sessions.length,
    untrust: latest?.days == null || managed || latest?.proxy || latest?.sessions.length,
    restore: !latest?.pending,
  };
  all("[data-action],form button,#grants button").forEach(b => {
    b.disabled = pending || disconnected || !latest || !!disabled[b.dataset.action];
  });
}
function showTrend(buckets) {
  const chart = el("bars");
  const max = Math.max(...buckets.map(pair => pair[0]+pair[1]));
  el("trend").hidden = !max;
  if (!max) return;
  const parts = [];
  let allowed = 0, blocked = 0;
  buckets.forEach(([ok, denied], i) => {
    allowed += ok;
    blocked += denied;
    let y = 58;
    for (const [count, name] of [[ok, "allowed"], [denied, "blocked"]]) {
      if (!count) continue;
      const height = count * 56 / max;
      y -= height;
      const bar = document.createElementNS(chart.namespaceURI, "rect");
      const title = document.createElementNS(chart.namespaceURI, "title");
      title.textContent = (14-i) + " min ago, " + count + " " + name;
      bar.append(title);
      for (const [k,v] of Object.entries({x:i*30+4,y,width:22,height,rx:2,class:name}))
        bar.setAttribute(k, v);
      parts.push(bar);
    }
  });
  chart.setAttribute("aria-label", "Recent sample in the last 15 minutes. " + allowed + " allowed, " + blocked + " blocked.");
  chart.replaceChildren(...parts);
}
function showEvents() {
  const records = activity.filter(e => (e.host || e.blocked) && (el("filter").value === "all" || e.blocked));
  el("empty").hidden = records.length > 0;
  el("events").replaceChildren(...records.map(event => {
    const tr = node("tr", "");
    tr.append(node("td", new Date(event.at).toLocaleTimeString()),
      node("td", event.host || "Local"),
      node("td", event.event.replaceAll("_", " "), event.blocked ? "warn" : ""));
    return tr;
  }));
}
el("filter").onchange = showEvents;
el("notify").onchange = async () => {
  if (el("notify").checked && (!("Notification" in window) || await Notification.requestPermission() !== "granted")) {
    el("notify").checked = false;
    message("Notifications unavailable. Check this browser's site permissions.", true);
  }
};
function render(s) {
  activity = s.activity;
  showTrend(s.trend);
  const blocked = activity.find(e => e.blocked);
  if (lastBlocked !== null && blocked && blocked.at > lastBlocked && el("notify").checked) {
    try { new Notification("Veil blocked an event", {body: "Check network activity for details."}); }
    catch { el("notify").checked = false; }
  }
  lastBlocked = Math.max(lastBlocked || 0, blocked?.at || 0);
  text("summary", s.sessions.length ? "Tracking local command sessions." : "No command sessions are running.");
  text("version", "Veil " + s.report.version + " / " + s.report.os);
  text("window", "Traffic from the latest 100 events. Totals cover " + s.report.events + " recorded events.");
  text("active", s.sessions.length);
  for (const name of ["blocked", "allowed", "scrubbed"]) text(name, s.report[name]);
  text("trust", s.ca ? "Trusted" : "Not trusted");
  text("pending", s.pending);
  text("proxy", s.proxy ? "Running" : "Stopped");
  text("address", s.proxy || "Stopped. Individual command sessions use separate proxies.");
  text("certificate", (s.ca ? "Trusted. " : "Not trusted. ") + (s.days == null ? "No readable certificate." :
    (s.days <= 30 ? "Renewal due. " : "") + s.days + " days remaining."));
  text("recovery", s.pending + " pending backup records.");
  text("mode", s.mode);
  text("optin", s.temporary ? "On" : "Off");
  text("team", s.team ? "Present" : "None");
  if (sessionState !== JSON.stringify(s.sessions)) {
    sessionState = JSON.stringify(s.sessions);
    text("sessions", "");
    if (!s.sessions.length) el("sessions").append(node("p", "Waiting for an agent to start."));
    for (const a of s.sessions) {
      const line = row("sessions", a.agent, a.mode + " / " + a.files + " files");
      if (a.keys.length) {
        const details = node("details", "");
        details.append(node("summary", a.keys.length + " blinded keys"), node("p", a.keys.join(", ")));
        line.append(details);
      }
    }
  }
  text("shellStatus", s.wrappers === true ? "Veil commands found in your shell profile. Restart the terminal to pick up changes." :
    s.wrappers === false ? "Automatic protection is off. Use guided setup to select installed agents." : "Could not read the shell profile.");
  text("editors", "");
  for (const editor of s.editors)
    {
      const item = row("editors", editorName(editor.name), editor.connected ? "Proxy configured" :
        editor.managed ? "Settings saved, check proxy" : editor.installed ? "Detected" : "Not detected");
      if (editor.managed) {
        const restore = node("button","Restore " + editorName(editor.name));
        restore.dataset.action = "editor_off";
        restore.onclick = () => act("editor_off", {target:editor.name});
        item.append(restore);
      }
    }
  text("keys", "");
  if (!s.keys.length) el("keys").append(node("p", "No explicit rules in this project."));
  for (const name of s.keys) el("keys").append(node("div", name, "row"));
  if (grantState !== JSON.stringify(s.grants)) {
    grantState = JSON.stringify(s.grants);
    text("grants", "");
    if (!Object.keys(s.grants).length) el("grants").append(node("p", "No temporary grants."));
    for (const [host, expiry] of Object.entries(s.grants)) {
      const line = row("grants", host, "Until " + new Date(expiry).toLocaleTimeString());
      const remove = node("button", "Revoke");
      remove.onclick = () => act("revoke", {host});
      line.append(remove);
    }
  }
  showEvents();
}
async function refresh() {
  if (loading) return;
  loading = true;
  try {
    const response = await fetch("/api", {headers: {"X-Veil-Key": key}, signal: AbortSignal.timeout(10000)});
    if (!response.ok) throw Error(response.status === 403 ? "Open the private link printed by Veil." : "Check veil config validate and the audit file.");
    latest = await response.json();
    render(latest);
    if (disconnected) { el("message").hidden = true; disconnected = false; }
    if (!wizard.seen) {
      wizard.seen = true;
      if (latest.welcome) beginSetup();
    }
    text("live", "Connected");
    el("live").className = "good";
  } catch (e) {
    disconnected = true;
    text("live", "Disconnected");
    el("live").className = "warn";
    message("Showing last available data. " + e.message, true);
  } finally { loading = false; controls(); }
}
const warnings = {
  shell_off: "Remove Veil command wrappers from your shell profiles? Restart the terminal afterwards.",
  editor_off: "Restore this editor? If it is the last managed editor, Veil also stops the shared proxy and removes login startup. Existing certificate trust stays in place.",
  enable: "Install a trusted root certificate, start the shared proxy at login and modify all detected editor settings?",
  disable: "Restore all managed editor settings, remove autostart and stop the shared proxy?",
  renew: "Replace the current CA and remove its trust entry? You will need to install trust for the new CA separately.",
  trust: "Add the Veil root CA to your trust store?",
  untrust: "Remove Veil trust and local CA files? Disable editor integration first.",
  stop: "Stop the shared proxy? Managed editors may lose connectivity.",
  restore: "Restore eligible interrupted sessions? Files with conflicts will be retained.",
};
const commands = {shell_off:"unprotect",editor_off:"gui disable",verify:"verify", preview:"recover --dry-run", restore:"recover",
  ca:"ca init", renew:"ca renew", trust:"ca install", untrust:"ca uninstall", enable:"gui enable", disable:"gui disable",
  start:"proxy start", stop:"proxy stop", allow:"allow --help", revoke:"revoke --help"};
async function act(name, data = {}) {
  if (pending || disconnected || !latest || wizard.open) return;
  const prompt = name === "allow" ? "Allow " + data.host + " for " + data.minutes + " minutes on all opted-in proxies?" : warnings[name];
  if (prompt && !confirm(prompt)) return;
  pending = true;
  controls();
  message(name === "allow" || name === "revoke" ? "Updating temporary access..." : "Running veil " + commands[name] + "...");
  try {
    await post(name,data);
    if (name === "allow") document.querySelector("form").reset();
    message(name === "verify" ? "Offline proxy check passed." : name === "preview" ? "Recovery check passed. No files were restored." : "Completed. " + (["enable","disable","editor_off"].includes(name) ? "Restart your editors." : ""));
  } catch {
    message("Could not confirm completion. Check the current status and run veil " + commands[name] + " in your terminal for details.", true);
  } finally {
    pending = false;
    controls();
    await refresh();
  }
}
all("[data-action]").forEach(b => b.onclick = () => act(b.dataset.action));
document.querySelector("form").onsubmit = event => {
  event.preventDefault();
  const data = new FormData(event.target);
  const host = data.get("host").trim();
  if (!host || host.length > 253 || host.split(".").some(label => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label))) {
    message("Enter a single host such as api.example.com, without a URL, path, port or wildcard.", true);
    event.target.elements.namedItem("host").focus();
    return;
  }
  act("allow", {host, minutes:Number(data.get("minutes"))});
};
async function post(name,data={}) {
  const response = await fetch("/action",{method:"POST",
    headers:{"X-Veil-Key":key,"Content-Type":"application/json"},
    body:JSON.stringify({name,...data})});
  if (!response.ok) throw Error(String(response.status));
}
const editorName = name => ({cursor:"Cursor",windsurf:"Windsurf",vscode:"VS Code"})[name] || name;
const wizard = {seen:false,open:false,step:0};
function beginSetup() {
  if (!latest || pending || disconnected) return;
  Object.assign(wizard,{open:true,step:0,choice:"explore",login:false,agents:[],applied:false,checked:false});
  el("message").hidden = true;
  el("welcome").hidden = false;
  document.documentElement.classList.toggle("guided",true);
  drawSetup();
}
function option(title, detail, selected, change, radio=false) {
  const label = node("label","");
  const input = node("input","");
  input.type = radio ? "radio" : "checkbox";
  if (radio) input.name = "destination";
  input.checked = selected;
  input.onchange = () => change(input.checked);
  const body = node("div","");
  body.append(node("strong",title),node("small",detail));
  label.append(input,body);
  el("wizardContent").append(label);
}
function setupNote(value,cls="") {
  text("wizardNote",value);
  el("wizardNote").className=cls;
}
function drawSetup() {
  const {step,choice} = wizard;
  text("stepLabel", "Step " + Math.min(3,step+1) + " of 3");
  el("stepProgress").value = Math.min(3,step+1);
  el("previous").hidden = !step || step===3;
  el("later").hidden = step===3;
  el("shield").hidden = step===1 || step===2;
  const content = el("wizardContent");
  content.replaceChildren();
  setupNote("");
  if (step===0) {
    text("wizardTitle","Welcome to Veil");
    text("wizardIntro","Veil helps keep passwords and API keys out of AI coding tools. Start with five offline checks using a sample key.");
    content.append(node("div","The checks run on this computer. Your editor settings, accounts and files stay unchanged.","setupInfo"));
    text("next","Run offline checks");
  } else if (step===1) {
    text("wizardTitle","What would you like to protect?");
    text("wizardIntro","All five offline checks passed. Choose one option now. You can run setup again to add more.");
    const pick=(value,title,detail)=>option(title,detail,choice===value,()=>{wizard.choice=value;},true);
    pick("explore","Explore the dashboard","Look around without changing your apps.");
    for (const ed of latest.editors.filter(e=>e.installed)) {
      pick(ed.name,editorName(ed.name),ed.connected?"Already configured. Review your settings.":"Filter supported requests in this editor.");
    }
    if (latest.agents?.length && latest.wrappers===false)
      pick("shell","Terminal agents",latest.agents.join(", "));
    if (latest.wrappers) setupNote("Veil commands already exist in your terminal profiles. They will stay unchanged.");
    else if (!latest.editors.some(e=>e.installed) && !latest.agents?.length)
      setupNote("No supported apps detected. Open your editor once or install an agent, then return to Guided setup.");
    if (latest.pending) setupNote("An interrupted session needs attention. Check File recovery in Settings before starting an agent.","warn");
    text("next","Review");
  } else if (step===2) {
    text("wizardTitle","Review your choice");
    if (choice==="explore") {
      text("wizardIntro","No app settings will change. Opening the dashboard alone does not protect your apps.");
      text("next","Open dashboard");
    } else if (choice==="shell") {
      text("wizardIntro","Choose commands to run through this copy of Veil in new terminals. This adds functions to your shell profiles. Existing Veil commands will never be replaced here.");
      for (const agent of latest.agents) {
        option(agent,"Use Veil when you type this command",wizard.agents.includes(agent),checked=>{
          wizard.agents=wizard.agents.filter(name=>name!==agent);
          if (checked) wizard.agents.push(agent);
          setupNote("");
        });
      }
      setupNote("Keep this copy of Veil in place. You can remove the commands in Settings.");
      text("next","Enable commands");
    } else {
      const name=editorName(choice);
      text("wizardTitle","Set up " + name);
      text("wizardIntro","Save your work and close " + name + " before continuing. This changes how the editor connects to the internet.");
      const list=node("ul","");
      list.append(
        node("li","Back up this editor's settings, then route supported requests through Veil on this computer."),
        node("li",latest.ca ? "Use your existing trusted Veil certificate." :
          "Install a trusted root certificate so Veil can inspect encrypted traffic. Other apps may also trust certificates signed by this root."),
        node("li","Start the shared proxy. The editor may lose internet access if this service stops."));
      content.append(list);
      option("Start the proxy when I sign in","Leave unchecked to keep current login settings.",wizard.login,v=>{wizard.login=v;});
      setupNote("Restore this editor in Settings. You can remove trust separately once no editors use Veil.");
      text("next","Enable for " + name);
    }
  } else {
    const name = editorName(choice);
    text("wizardTitle",choice==="shell"?"Restart your terminal":"Restart " + name);
    text("wizardIntro",choice==="shell" ? "Veil commands are set up for " + wizard.agents.join(", ") + ". Open a new terminal for the changes to take effect." :
      name + " is configured to use the shared proxy. Reopen the editor and check Network activity when you use it.");
    text("next","Open dashboard");
  }
  el("wizardTitle").focus();
  window.scrollTo(0,0);
}
async function finishSetup() {
  await post("finish");
  wizard.open=false;
  el("welcome").hidden=true;
  document.documentElement.classList.toggle("guided",false);
  el("replay").focus();
}
async function advanceSetup(skip=false) {
  if (!wizard.open || pending || disconnected) return;
  const {choice,step}=wizard;
  if (!skip && step===2 && choice==="shell" && !wizard.agents.length) {
    setupNote("Select at least one agent or go back to explore the dashboard.","warn");
    return;
  }
  pending=true;
  controls();
  const buttons=[el("next"),el("previous"),el("later")];
  buttons.forEach(b=>{b.disabled=true;});
  try {
    if (skip || step===3 || (step===2 && choice==="explore")) {
      await finishSetup();
    } else if (step===0) {
      setupNote("Checking placeholder handling, blocked requests and response filtering...");
      await post("verify");
      wizard.step=1;
    } else if (step===1) {
      wizard.step=2;
    } else {
      setupNote("Applying the settings you selected...");
      if (choice==="shell") await post("shell_on",{agents:wizard.agents});
      else await post("editor_on",{target:choice,login:wizard.login});
      wizard.step=3;
    }
    if (wizard.open) drawSetup();
  } catch (error) {
    const tip=skip || step===3 || (step===2 && choice==="explore") ?
      "Could not save setup progress. Check that your Veil folder is writable." :
      step===0 ? "The offline check did not finish. Retry or skip setup to review the dashboard." :
      choice==="shell" ? "Could not update the terminal profiles. Check the existing Veil commands in Settings." :
      "Setup did not finish. Some changes may have been applied. Check the certificate, proxy and editor in Settings before retrying.";
    setupNote(error.message==="409" ? "Another change is in progress. Please retry shortly." : tip,"warn");
  } finally {
    pending=false;
    buttons.forEach(b=>{b.disabled=false;});
    controls();
    if (step>=2 || skip) await refresh();
  }
}
el("next").onclick=()=>advanceSetup();
el("later").onclick=()=>advanceSetup(true);
el("previous").onclick=()=>{if (!pending && wizard.step>0 && wizard.step<3) {wizard.step--;drawSetup();}};
el("replay").onclick=beginSetup;
el("shellSetup").onclick=beginSetup;
controls();
refresh();
setInterval(refresh, 4000);
