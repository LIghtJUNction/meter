// Exercise the exact standalone consent script, without credentials or network.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const source = fs.readFileSync(path.join(__dirname, "../src/consent-single-submit.js"), "utf8");
function fixture(lang = "zh-CN") {
    const listeners = new Map();
    const attrs = new Map();
    const status = {textContent: ""};
    const recovery = {hidden: true};
    const form = {
        addEventListener(type, fn) { listeners.set(type, fn); },
        setAttribute(name, value) { attrs.set(name, value); },
    };
    const nodes = {"ssmcp-oauth-consent": form, "ssmcp-oauth-consent-status": status, "ssmcp-oauth-consent-recovery": recovery};
    let timer;
    let delay;
    const window = {
        setTimeout(fn, ms) { timer = fn; delay = ms; return 1; },
        clearTimeout() { timer = undefined; },
        addEventListener(type, fn) { listeners.set(type, fn); },
    };
    vm.runInNewContext(source, {window, document: {documentElement: {lang}, getElementById: id => nodes[id]}});
    const submitter = {name:"terminal", value:"deny", disabled:false};
    const submit = () => {
        const event = {submitter, prevented:false, preventDefault() { this.prevented=true; }};
        listeners.get("submit")(event);
        return event.prevented;
    };
    return {attrs,status,recovery,submit,submitter,fire:()=>timer(),delay:()=>delay,
        hasTimer:()=>Boolean(timer),event:(name,args)=>listeners.get(name)(args)};
}
const slow = fixture();
assert.equal(slow.submit(), false);
assert.equal(slow.attrs.get("aria-busy"), "true");
assert.equal(slow.recovery.hidden,true);
assert.equal(slow.delay(),10000);
assert.equal(slow.submit(),true);
assert.deepEqual(slow.submitter,{name:"terminal",value:"deny",disabled:false});
slow.fire();
assert.equal(slow.attrs.get("aria-busy"),"false");
assert.equal(slow.recovery.hidden,false);
assert.match(slow.status.textContent,/结果尚未确认/);
assert.equal(slow.submit(),true,"uncertain POST must not replay");
const restored=fixture();
assert.equal(restored.submit(),false);
restored.event("pagehide",{});
assert.equal(restored.hasTimer(),false);
restored.event("pageshow",{persisted:true});
assert.equal(restored.recovery.hidden,false);
assert.equal(restored.submit(),true);
const untouched=fixture();
untouched.event("pageshow",{persisted:true});
assert.equal(untouched.recovery.hidden,true);
assert.equal(untouched.submit(),false);
const english=fixture("en");
assert.equal(english.submit(),false);
assert.match(english.status.textContent,/Submitting authorization/);
english.fire();
assert.match(english.status.textContent,/return is not confirmed/);
assert.equal(english.submit(),true);
console.log("PASS standalone consent: native submitter, single POST, timeout, BFCache recovery");
