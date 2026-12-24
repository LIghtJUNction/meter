"use strict";
(() => {
  const en = document.documentElement.lang === "en";
  const status = document.getElementById("status");
  const buttons = [...document.querySelectorAll("#login,#enroll,#remove")];
  async function request(action, body) {
    const result = await fetch("/account/passkeys/" + action, {
      method: "POST",
      credentials: "same-origin",
      redirect: "error",
      headers: {"Content-Type": "application/json", "X-SSMCP-Passkey": "1"},
      body: JSON.stringify(body)
    });
    if (!result.ok) throw new Error("request");
    return result.json();
  }
  async function run(action) {
    if (action === "remove" && !window.confirm(en ? "Remove all passkeys from this account? You will need to sign in with GitHub afterwards." : "移除这个账户的全部通行密钥？之后需要通过 GitHub 登录。")) return;
    buttons.forEach(b => {b.disabled = true;});
    try {
      let result;
      if (action === "remove") {
        result = await request("remove", {});
      } else {
        const pk = window.PublicKeyCredential;
        if (!pk || !pk.parseCreationOptionsFromJSON || !pk.parseRequestOptionsFromJSON || !pk.prototype.toJSON) {
          status.textContent = en ? "Use a newer browser with passkey support." : "请使用支持通行密钥的新版浏览器。";
          return;
        }
        status.textContent = en ? "Verify your identity on your device…" : "在设备上确认身份…";
        const oauth = new URLSearchParams(location.search).get("oauth") === "1";
        const challenge = await request(action, {oauth});
        const credential = action === "enroll"
          ? await navigator.credentials.create({publicKey: pk.parseCreationOptionsFromJSON(challenge.publicKey)})
          : await navigator.credentials.get({publicKey: pk.parseRequestOptionsFromJSON(challenge.publicKey)});
        result = await request("finish", {credential: credential.toJSON()});
      }
      if (!["/account", "/account/passkeys", "/oauth/consent"].includes(result.next)) throw new Error("destination");
      location.replace(result.next);
    } catch (error) {
      status.textContent = error.name === "NotAllowedError"
        ? (en ? "Cancelled or timed out. Try again." : "已取消或验证超时，请重试。")
        : (en ? "Passkey verification did not complete. Try again or sign in with GitHub." : "通行密钥验证未完成，请重试或用 GitHub 登录。");
    } finally {
      buttons.forEach(b => {b.disabled = false;});
    }
  }
  for (const button of buttons) button.addEventListener("click", () => run(button.id));
})();
