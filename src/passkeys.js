"use strict";
(() => {
  const t = (zh, en) => document.documentElement.lang.startsWith("zh") ? zh : en;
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
    if (action === "remove" && !window.confirm(t("移除这个账户的全部通行密钥？之后需要通过 GitHub 登录。", "Remove all passkeys for this account? You will need GitHub to sign in afterwards."))) return;
    buttons.forEach(b => {b.disabled = true;});
    try {
      let result;
      if (action === "remove") {
        result = await request("remove", {});
      } else {
        const pk = window.PublicKeyCredential;
        if (!pk || !pk.parseCreationOptionsFromJSON || !pk.parseRequestOptionsFromJSON || !pk.prototype.toJSON) {
          status.textContent = t("请使用支持通行密钥的新版浏览器。", "Use a recent browser that supports passkeys.");
          return;
        }
        status.textContent = t("在设备上确认身份…", "Confirm your identity on the device…");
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
        ? t("已取消或验证超时，请重试。", "Cancelled or timed out. Try again.")
        : t("通行密钥验证未完成，请重试或用 GitHub 登录。", "Passkey verification was not completed. Try again or use GitHub.");
    } finally {
      buttons.forEach(b => {b.disabled = false;});
    }
  }
  for (const button of buttons) button.addEventListener("click", () => run(button.id));
})();
