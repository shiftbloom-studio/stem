// SPDX-License-Identifier: MIT
// Small upgrades for the operator dashboard. Every page works without them: the copy button stays hidden,
// confirmation pages are real pages, and forms just submit. Nothing here fetches data.

const $$ = <T extends Element = HTMLElement>(sel: string, root: ParentNode = document) => Array.from(root.querySelectorAll<T>(sel));

/** A page that came back with form errors puts keyboard and screen-reader focus on the summary, whose links lead to the fields. */
function errorSummary() {
  const summary = document.querySelector<HTMLElement>("[data-error-summary]");
  if (!summary) return;
  summary.focus({ preventScroll: true });
  summary.scrollIntoView({ block: "nearest" });
}

/** The secret shown once: a copy button, and a quiet "Copied." for screen readers. */
function copyButtons() {
  for (const btn of $$<HTMLButtonElement>("[data-copy]")) {
    btn.hidden = false;
    btn.addEventListener("click", async () => {
      const text = document.getElementById(btn.dataset.copy || "")?.textContent || "";
      const done = document.querySelector<HTMLElement>("[data-copied]");
      try {
        await navigator.clipboard.writeText(text);
        if (done) { done.textContent = "Copied."; done.hidden = false; }
      } catch {
        // No clipboard permission: select the text so Ctrl+C works.
        const el = document.getElementById(btn.dataset.copy || "");
        if (el) { const r = document.createRange(); r.selectNodeContents(el); const s = getSelection(); s?.removeAllRanges(); s?.addRange(r); }
        if (done) { done.textContent = "Select the text and copy it."; done.hidden = false; }
      }
    });
  }
}

/** A link to a confirmation page opens the same form in a <dialog> instead. Cancel comes first and has focus. */
function confirmDialogs() {
  if (typeof HTMLDialogElement === "undefined") return;
  for (const link of $$<HTMLAnchorElement>("a[data-confirm]")) {
    link.addEventListener("click", (e) => {
      if (e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
      const tpl = document.getElementById(link.dataset.confirm || "") as HTMLTemplateElement | null;
      if (!tpl) return;
      e.preventDefault();
      const dialog = document.createElement("dialog");
      dialog.className = "confirm";
      dialog.append(tpl.content.cloneNode(true));
      const title = dialog.querySelector("h2");
      if (title) { title.id = "dialog-title"; dialog.setAttribute("aria-labelledby", "dialog-title"); }
      const cancel = dialog.querySelector<HTMLAnchorElement>("[data-cancel]");
      let cancelBtn: HTMLButtonElement | null = null;
      if (cancel) {
        cancelBtn = document.createElement("button");
        cancelBtn.type = "button";
        cancelBtn.className = cancel.className;
        cancelBtn.textContent = cancel.textContent;
        cancelBtn.addEventListener("click", () => dialog.close());
        cancel.replaceWith(cancelBtn);
      }
      dialog.addEventListener("close", () => { dialog.remove(); link.focus(); });
      // A click on the backdrop closes it too.
      dialog.addEventListener("click", (ev) => { if (ev.target === dialog) dialog.close(); });
      document.body.append(dialog);
      dialog.showModal();
      cancelBtn?.focus();
    });
  }
}

/** Saving a role is only possible once the role changed. */
function roleSelects() {
  for (const sel of $$<HTMLSelectElement>("select[data-role-select]")) {
    const save = sel.closest("form")?.querySelector<HTMLButtonElement>("[data-save]");
    if (!save) continue;
    const sync = () => { save.disabled = sel.value === sel.dataset.initial; };
    sync();
    sel.addEventListener("change", sync);
  }
}

/** A submitted form says what it is doing and can't be sent twice. */
function busyForms() {
  document.addEventListener("submit", (e) => {
    const form = e.target as HTMLFormElement;
    const btn = (e as SubmitEvent).submitter as HTMLButtonElement | null;
    if (!btn?.dataset.busy) return;
    const label = btn.textContent;
    setTimeout(() => { btn.disabled = true; btn.textContent = btn.dataset.busy || label; }, 0);
    // Back/forward cache: the page comes back as it was left. Reset it.
    addEventListener("pageshow", () => { btn.disabled = false; btn.textContent = label; }, { once: true });
  });
}

export function operator() {
  errorSummary();
  copyButtons();
  confirmDialogs();
  roleSelects();
  busyForms();
}
