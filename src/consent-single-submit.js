(() => {
    "use strict";
    const form = document.getElementById("ssmcp-oauth-consent");
    if (!form) return;
    let submitted = false;
    form.addEventListener("submit", (event) => {
        if (submitted) {
            event.preventDefault();
            return;
        }
        // Do not disable or replace the submitter: its name and value encode
        // the selected grant (or denial) in the browser's native form request.
        submitted = true;
        form.setAttribute("aria-busy", "true");
        const status = document.getElementById("ssmcp-oauth-consent-status");
        if (status) status.textContent = "正在返回 App，请勿重复提交。";
    });
})();
