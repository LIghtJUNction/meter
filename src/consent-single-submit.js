(() => {
    "use strict";
    const form = document.getElementById("ssmcp-oauth-consent");
    if (!form) return;
    const status = document.getElementById("ssmcp-oauth-consent-status");
    const recovery = document.getElementById("ssmcp-oauth-consent-recovery");
    const en = document.documentElement.lang === "en";
    let submitted = false;
    let timer;
    const uncertain = () => {
        if (!submitted) return;
        form.setAttribute("aria-busy", "false");
        if (status) status.textContent = en ? "Authorization was submitted, but the return is not confirmed. Check the connection in the app first; if it is still disconnected, check whether this request is still valid." : "授权请求已提交，返回结果尚未确认。请先回 App 查看连接；如仍未连接，可检查当前请求是否仍有效。";
        if (recovery) recovery.hidden = false;
    };
    form.addEventListener("submit", (event) => {
        if (submitted) {
            event.preventDefault();
            return;
        }
        // Do not disable or replace the submitter: its name and value encode
        // the selected grant (or denial) in the browser's native form request.
        submitted = true;
        form.setAttribute("aria-busy", "true");
        if (status) status.textContent = en ? "Submitting authorization and waiting to return to the app." : "正在提交授权并等待返回 App。";
        // A cancelled/blocked navigation or a slow network must not leave an
        // indefinite progress indication. Never retry an uncertain POST.
        timer = window.setTimeout(uncertain, 10000);
    });
    window.addEventListener("pagehide", () => window.clearTimeout(timer));
    window.addEventListener("pageshow", (event) => {
        if (event.persisted && submitted) uncertain();
    });
})();
