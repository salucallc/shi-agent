// shi-agent app: the only script. Shows that a slow action is running, and Ctrl+Enter to send.
"use strict";
document.addEventListener("submit", function (e) {
  var f = e.target;
  var b = e.submitter || f.querySelector("button[type=submit]");
  window.setTimeout(function () {
    f.querySelectorAll("button[type=submit]").forEach(function (x) { x.disabled = true; });
    var s = b && b.nextElementSibling && b.nextElementSibling.classList.contains("busy") ? b.nextElementSibling
      : f.querySelector(".busy");
    if (s) { s.hidden = false; }
  }, 0);
});
document.addEventListener("keydown", function (e) {
  if (e.key === "Enter" && (e.ctrlKey || e.metaKey) && e.target.matches("textarea[data-send]")) {
    e.preventDefault();
    e.target.form.requestSubmit();
  }
});
window.addEventListener("load", function () {
  var t = document.querySelector("textarea[data-send]");
  if (t) { t.focus(); }
  var end = document.getElementById("end");
  if (end && !location.hash) { end.scrollIntoView({ block: "end" }); }
});
