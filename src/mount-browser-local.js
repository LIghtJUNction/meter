(() => {
    "use strict";
    // A browser may restore a no-store document from its back/forward cache.
    // Hide its stale account listing before caching and require the ordinary
    // authenticated navigation when restored. Never reconstruct rows from local data.
    const directory = document.querySelector(".browser");
    window.addEventListener("pagehide", event => {
        if (event.persisted && directory) directory.hidden = true;
    });
    window.addEventListener("pageshow", event => {
        if (event.persisted) location.reload();
    });
    const panel = document.querySelector(".local-browser");
    if (!panel || !/^[a-f0-9]{64}$/.test(panel.dataset.localKey)) return;
    const note = panel.querySelector(".local-note");
    const input = panel.querySelector("#mount-filter");
    const result = panel.querySelector(".local-result");
    const tabs = [...panel.querySelectorAll("[data-filter]")];
    const rows = [...document.querySelectorAll(".browser tbody tr")].map(row => ({
        row,
        name: row.querySelector(".entry-name > span:last-child")?.textContent || "",
        link: row.querySelector("a.entry-name"),
        star: row.querySelector(".local-star"),
    }));
    const key = "ssmcp.mounts.v1." + panel.dataset.localKey;
    const valid = x => typeof x === "string" && /^[a-f0-9]{64}$/.test(x);
    const clean = xs => Array.isArray(xs) ? [...new Set(xs.filter(valid))].slice(0, 64) : [];
    let state = {favorite: [], recent: []};
    let persistent = true;
    try {
        const saved = localStorage.getItem(key);
        if (saved && saved.length <= 10000) {
            try {
                const parsed = JSON.parse(saved);
                state = {favorite: clean(parsed?.favorite), recent: clean(parsed?.recent)};
            } catch { /* A malformed local record is never trusted. It can be cleared. */ }
        }
    } catch { persistent = false; }
    const warn = () => { note.textContent = note.dataset.unavailable; };
    if (!persistent) warn();
    function save() {
        if (!persistent) return;
        try { localStorage.setItem(key, JSON.stringify(state)); }
        catch { persistent = false; warn(); }
    }
    let filter = "all";
    function refresh() {
        const query = input.value.trim().toLocaleLowerCase();
        let count = 0;
        for (const item of rows) {
            const id = item.star?.dataset.localId;
            const favorite = valid(id) && state.favorite.includes(id);
            if (item.star && valid(id)) {
                item.star.hidden = false;
                item.star.textContent = favorite ? "★" : "☆";
                item.star.setAttribute("aria-pressed", String(favorite));
                item.star.setAttribute("aria-label", `${favorite ? note.dataset.unstar : note.dataset.star} ${item.name}`);
            }
            item.row.hidden = !item.name.toLocaleLowerCase().includes(query) ||
                (filter !== "all" && (!valid(id) || !state[filter].includes(id)));
            if (!item.row.hidden) count++;
        }
        result.textContent = !count ? note.dataset.empty :
            (filter !== "all" || query ? `${count} / ${rows.length}` : "");
        for (const tab of tabs) tab.setAttribute("aria-pressed", String(tab.dataset.filter === filter));
    }
    for (const item of rows) {
        const id = item.star?.dataset.localId;
        if (!valid(id)) continue;
        item.star.addEventListener("click", () => {
            state.favorite = state.favorite.includes(id)
                ? state.favorite.filter(x => x !== id)
                : [id, ...state.favorite].slice(0, 64);
            save(); refresh();
        });
        const opened = () => {
            state.recent = [id, ...state.recent.filter(x => x !== id)].slice(0, 64);
            save();
        };
        item.link?.addEventListener("click", opened);
        item.link?.addEventListener("auxclick", e => { if (e.button === 1) opened(); });
    }
    input.addEventListener("input", refresh);
    for (const tab of tabs) tab.addEventListener("click", () => { filter = tab.dataset.filter; refresh(); });
    panel.querySelector(".local-clear").addEventListener("click", () => {
        state = {favorite: [], recent: []};
        try { localStorage.removeItem(key); }
        catch { persistent = false; warn(); }
        refresh();
    });
    panel.hidden = false;
    refresh();
})();
