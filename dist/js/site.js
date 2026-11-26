import { AgentGuardApp } from "./app.js";

export class AssistantMount {
  static GREETING =
    "I am the AgentGuard Security Coordinator. Ask me to audit a site (like ../demos/trap-agent/ or ../demos/clean-agent/), explain conformance or prompt-injection findings, generate a hardened manifest patch, or pin a SHA-256 baseline.";

  static DIALOGS = {
    pin_site_fingerprint: {
      title: "Pin SHA-256 Fingerprint Baseline?",
      sentence:
        "This saves the site's canonical SHA-256 fingerprint to your browser's localStorage so future audits detect silent manifest or prompt swaps.",
      confirm: "Pin SHA-256 Baseline",
      decline: "Don't Pin",
    },
  };

  static async start() {
    const status = document.querySelector("#assistant-status");
    const siteBase = new URL("../", import.meta.url).href;
    try {
      const { boot } = await import("../runtime/index.js");
      const booted = await boot("#agent-app", {
        originUrl: siteBase,
        sandboxWorkerUrl: new URL("runtime/sandbox-worker.js", siteBase).href,
      });
      AssistantMount.engine = booted.engine;
      AssistantMount.defaultReview = booted.engine.onActionConfirm;
      booted.engine.onActionConfirm = AssistantMount.review;
      AssistantMount.defaultConsent = booted.engine.onConsent;
      booted.engine.onConsent = AssistantMount.consent;

      const needsKey =
        !booted.engine.mockLLM &&
        (!booted.engine.byokKey || booted.engine.byokKey === "demo");
      if (status) {
        status.textContent = needsKey
          ? "Assistant needs your AI provider key in AI model settings below."
          : "Assistant connected to AgentGuard.";
      }
      if (!needsKey) {
        AssistantMount.greet();
      }
      return booted.engine;
    } catch (error) {
      if (status) {
        status.textContent =
          "The assistant could not load. You can still use the AgentGuard dashboard directly.";
      }
      console.error("AgentGuard assistant startup failed", error);
      return null;
    }
  }

  static greet() {
    const first = document.querySelector("#ns-msgs .ns-msg.bot");
    if (first) {
      first.textContent = AssistantMount.GREETING;
    }
  }

  static async review(items) {
    let confirmed = false;
    const pageOrigin = new URL(document.URL).origin;
    if (items.length > 1) {
      for (const item of items) {
        if (item.origin === pageOrigin && Object.hasOwn(AssistantMount.DIALOGS, item.action)) {
          throw new Error(
            `Nothing ran. "${AssistantMount.DIALOGS[item.action].confirm}" requires its own confirmation.`
          );
        }
      }
    }
    const own = items.length === 1 && items[0].origin === pageOrigin;
    if (own && Object.hasOwn(AssistantMount.DIALOGS, items[0].action)) {
      const content = AssistantMount.dialogContent(items[0]);
      if (content.refusal) {
        throw new Error(content.refusal);
      }
      confirmed = await new Promise((resolve) => AssistantMount.openDialog(content, resolve));
    } else {
      confirmed = await AssistantMount.defaultReview(items);
    }
    AssistantMount.keepFocusInChat();
    return confirmed;
  }

  static async consent(info) {
    const decision = await AssistantMount.defaultConsent(info);
    AssistantMount.keepFocusInChat();
    return decision;
  }

  static dialogContent(item) {
    let details = {};
    if (item.action === "pin_site_fingerprint") {
      const check = AgentGuardApp.checkPinRequest(item.arguments);
      if (!check.ok) {
        details = { refusal: check.reason };
      } else {
        details = {
          Brand: check.brand,
          URL: check.url,
          "SHA-256": check.sha256,
        };
      }
    }
    return {
      ...AssistantMount.DIALOGS[item.action],
      details,
      refusal: details.refusal,
      exact: `${item.action} on ${item.origin} (${item.effect})\n${JSON.stringify(item.arguments, null, 2)}`,
    };
  }

  static openDialog(content, resolve) {
    const dialog = document.createElement("dialog");
    dialog.className = "assistant-review";
    dialog.setAttribute("aria-labelledby", "assistant-review-title");

    const heading = document.createElement("h2");
    heading.id = "assistant-review-title";
    heading.textContent = content.title;
    heading.tabIndex = -1;

    const sentence = document.createElement("p");
    sentence.textContent = content.sentence;
    dialog.append(heading, sentence);

    const exact = document.createElement("details");
    const exactLabel = document.createElement("summary");
    exactLabel.textContent = "Technical details";
    const exactText = document.createElement("pre");
    exactText.textContent = content.exact;
    exact.append(exactLabel, exactText);

    const entries = Object.entries(content.details);
    if (entries.length) {
      const list = document.createElement("dl");
      for (const [label, value] of entries) {
        const term = document.createElement("dt");
        term.textContent = label;
        const desc = document.createElement("dd");
        desc.textContent = String(value);
        list.append(term, desc);
      }
      dialog.append(list);
    } else {
      exact.open = true;
    }

    const confirmBtn = document.createElement("button");
    confirmBtn.textContent = content.confirm;
    confirmBtn.addEventListener("click", () => dialog.close("confirm"));

    const declineBtn = document.createElement("button");
    declineBtn.className = "assistant-decline";
    declineBtn.textContent = content.decline;
    declineBtn.addEventListener("click", () => dialog.close("decline"));

    dialog.addEventListener("close", () => {
      dialog.remove();
      resolve(dialog.returnValue === "confirm");
    });

    dialog.append(exact, confirmBtn, declineBtn);
    document.body.append(dialog);
    dialog.showModal();
  }

  static keepFocusInChat() {
    if (document.activeElement === document.body || document.activeElement === null) {
      document.querySelector("#ns-input")?.focus();
    }
  }
}

if (typeof window !== "undefined") {
  await AssistantMount.start();
}
