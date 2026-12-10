/* Landing page flow: enter a domain, prove ownership, run the audit. */
(function () {
  "use strict";

  var form = document.getElementById("target-form");
  var input = document.getElementById("target");
  var button = document.getElementById("start-button");
  var flow = document.getElementById("flow");
  var status = document.getElementById("flow-status");
  var body = document.getElementById("flow-body");
  if (!form || !flow) return;

  var current = "";

  function setStatus(text, state) {
    flow.hidden = false;
    status.textContent = text;
    status.dataset.state = state || "";
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function copyRow(label, value) {
    var row = el("div", "copy-row");
    var code = el("code", null, value);
    var copy = el("button", null, "Copy");
    copy.type = "button";
    copy.addEventListener("click", function () {
      if (navigator.clipboard) {
        navigator.clipboard.writeText(value).then(function () {
          copy.textContent = "Copied";
          setTimeout(function () { copy.textContent = "Copy"; }, 1500);
        });
      }
    });
    row.appendChild(code);
    row.appendChild(copy);
    var wrap = el("div", "copy-wrap");
    wrap.appendChild(row);
    return wrap;
  }

  function post(url, payload) {
    return fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(payload)
    }).then(function (response) {
      return response.json().catch(function () { return {}; }).then(function (data) {
        if (!response.ok) {
          throw new Error(data.error || ("Request failed with status " + response.status));
        }
        return data;
      });
    });
  }

  function busy(text) {
    button.disabled = true;
    setStatus(text, "busy");
  }

  function idle() {
    button.disabled = false;
  }

  function runAudit(target) {
    busy("Running the audit. This takes a few seconds.");
    post("/api/audits", { url: target }).then(function (data) {
      setStatus("Report ready. Opening it now.", "ok");
      window.location.href = data.report_url;
    }).catch(function (error) {
      idle();
      setStatus(error.message, "error");
    });
  }

  function renderRun(target) {
    body.textContent = "";
    var paragraph = el("p", null,
      "Ownership of " + target + " is verified. The audit is read-only: it fetches public pages " +
      "and reads the responses.");
    var row = el("div", "run-row");
    var run = el("button", "button", "Run the audit");
    run.type = "button";
    run.addEventListener("click", function () { runAudit(target); });
    row.appendChild(run);
    body.appendChild(paragraph);
    body.appendChild(row);
    setStatus("Verified. Ready to scan.", "ok");
    idle();
  }

  function renderVerification(target, data) {
    body.textContent = "";
    body.appendChild(el("p", null,
      "Two ways to prove you control " + target + ". Use either one, then press Check verification."));

    var grid = el("div", "method-grid");

    var dns = el("div", "method");
    dns.appendChild(el("h3", null, "Option 1: DNS TXT record"));
    dns.appendChild(el("p", null, "Add this record at your DNS provider. It can stay in place."));
    dns.appendChild(copyRow("name", data.dns.name + "  TXT"));
    dns.appendChild(copyRow("value", data.dns.value));
    grid.appendChild(dns);

    var file = el("div", "method");
    file.appendChild(el("h3", null, "Option 2: verification file"));
    file.appendChild(el("p", null, "Publish this file at " + data.file.path + " with this content."));
    file.appendChild(copyRow("url", data.file.url));
    file.appendChild(copyRow("content", data.file.content));
    grid.appendChild(file);

    body.appendChild(grid);

    var row = el("div", "run-row");
    var check = el("button", "button", "Check verification");
    check.type = "button";
    check.addEventListener("click", function () {
      busy("Checking DNS and the verification file.");
      post("/api/targets/verify", { url: target }).then(function (result) {
        if (result.verified) {
          renderRun(target);
          return;
        }
        idle();
        setStatus("Not verified yet.", "error");
        var list = el("ul", "attempts");
        result.attempts.forEach(function (attempt) {
          var item = el("li");
          var verdict = el("span", attempt.passed ? "pass" : "fail", attempt.passed ? "passed" : "not found");
          item.appendChild(verdict);
          item.appendChild(document.createTextNode("  " + attempt.method + ": " + attempt.detail + " (" + attempt.checked + ")"));
          list.appendChild(item);
        });
        body.appendChild(list);
      }).catch(function (error) {
        idle();
        setStatus(error.message, "error");
      });
    });
    row.appendChild(check);
    body.appendChild(row);
    setStatus("Waiting for proof of ownership.", "");
    idle();
  }

  form.addEventListener("submit", function (event) {
    event.preventDefault();
    var target = (input.value || "").trim();
    if (!target) {
      input.focus();
      return;
    }
    current = target;
    busy("Checking the address.");
    post("/api/targets", { url: target }).then(function (data) {
      if (data.verified) {
        renderRun(data.target);
      } else {
        renderVerification(data.target, data);
      }
    }).catch(function (error) {
      idle();
      setStatus(error.message, "error");
    });
  });

  if (input.value) {
    form.dispatchEvent(new Event("submit", { cancelable: true }));
  }

  document.querySelectorAll("[data-print]").forEach(function (node) {
    node.addEventListener("click", function () { window.print(); });
  });
})();
