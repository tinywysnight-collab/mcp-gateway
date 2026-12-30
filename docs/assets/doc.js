(function () {
  var STORAGE_KEY = "mcp-gateway-doc-lang";
  var DOCS = [
    { href: "index.html", zh: "目录", en: "Index" },
    { href: "Architecture.html", zh: "架构", en: "Architecture" },
    { href: "Routes-and-Permissions.html", zh: "路由与权限", en: "Routes & Permissions" },
    { href: "Service-Onboarding.html", zh: "服务接入", en: "Onboarding" },
    { href: "API-Responses.html", zh: "API 响应", en: "API Responses" },
    { href: "Observability.html", zh: "可观测性", en: "Observability" },
    { href: "Local-Demo.html", zh: "本地运行", en: "Local Demo" },
    { href: "Minikube-OAuth.html", zh: "Minikube 与 Entra", en: "Minikube & Entra" },
    { href: "Verification.html", zh: "验收记录", en: "Verification" },
    { href: "Performance-2026-12-30.html", zh: "性能压测", en: "Performance" }
  ];

  function initialLang() {
    try {
      var params = new URLSearchParams(window.location.search);
      var q = params.get("lang");
      if (q === "zh" || q === "en") return q;
      var saved = window.localStorage.getItem(STORAGE_KEY);
      if (saved === "zh" || saved === "en") return saved;
    } catch (_) {}
    return "en";
  }

  function applyLang(lang) {
    document.documentElement.setAttribute("data-lang", lang);
    document.documentElement.setAttribute("lang", lang === "zh" ? "zh-CN" : "en");
    try {
      window.localStorage.setItem(STORAGE_KEY, lang);
    } catch (_) {}
    var buttons = document.querySelectorAll(".lang-toggle button[data-set-lang]");
    for (var i = 0; i < buttons.length; i++) {
      var active = buttons[i].getAttribute("data-set-lang") === lang;
      buttons[i].classList.toggle("active", active);
      buttons[i].setAttribute("aria-pressed", active ? "true" : "false");
    }
    var titleEl = document.querySelector("h1[data-lang='" + lang + "']");
    if (titleEl) {
      document.title = titleEl.textContent.trim() + " · MCP Gateway";
    }
  }

  function buildTopbar() {
    if (document.querySelector(".topbar")) return;
    var current = (window.location.pathname.split("/").pop() || "index.html");
    var header = document.createElement("header");
    header.className = "topbar";
    var inner = document.createElement("div");
    inner.className = "topbar-inner";

    var brand = document.createElement("a");
    brand.className = "brand";
    brand.href = "index.html";
    brand.textContent = "MCP Gateway Docs";
    inner.appendChild(brand);

    var nav = document.createElement("nav");
    nav.className = "nav-links";
    nav.setAttribute("aria-label", "Documentation navigation");
    for (var i = 0; i < DOCS.length; i++) {
      var item = DOCS[i];
      var a = document.createElement("a");
      a.href = item.href;
      if (current === item.href) a.className = "active";
      var zh = document.createElement("span");
      zh.setAttribute("data-lang", "zh");
      zh.textContent = item.zh;
      var en = document.createElement("span");
      en.setAttribute("data-lang", "en");
      en.textContent = item.en;
      a.appendChild(zh);
      a.appendChild(en);
      nav.appendChild(a);
    }
    inner.appendChild(nav);

    var toggle = document.createElement("div");
    toggle.className = "lang-toggle";
    toggle.setAttribute("role", "group");
    toggle.setAttribute("aria-label", "Language switch");
    [["en", "English"], ["zh", "中文"]].forEach(function (pair) {
      var btn = document.createElement("button");
      btn.type = "button";
      btn.setAttribute("data-set-lang", pair[0]);
      btn.textContent = pair[1];
      btn.addEventListener("click", function () { applyLang(pair[0]); });
      toggle.appendChild(btn);
    });
    inner.appendChild(toggle);
    header.appendChild(inner);
    document.body.insertBefore(header, document.body.firstChild);
  }

  function addCopyButtons() {
    var blocks = document.querySelectorAll("pre:not(.mermaid)");
    for (var i = 0; i < blocks.length; i++) {
      (function (pre) {
        if (pre.querySelector(".copy-btn")) return;
        var btn = document.createElement("button");
        btn.type = "button";
        btn.className = "copy-btn";
        btn.textContent = "Copy";
        btn.addEventListener("click", function () {
          var code = pre.querySelector("code");
          var text = code ? code.textContent : pre.textContent;
          if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(text).then(function () {
              btn.textContent = "Copied";
              setTimeout(function () { btn.textContent = "Copy"; }, 1400);
            });
          }
        });
        pre.appendChild(btn);
      })(blocks[i]);
    }
  }

  function initMermaid() {
    if (window.mermaid && document.querySelector(".mermaid")) {
      window.mermaid.initialize({
        startOnLoad: true,
        theme: "neutral",
        securityLevel: "loose"
      });
    }
  }

  applyLang(initialLang());
  document.addEventListener("DOMContentLoaded", function () {
    buildTopbar();
    addCopyButtons();
    applyLang(document.documentElement.getAttribute("data-lang") || initialLang());
    initMermaid();
  });
})();
