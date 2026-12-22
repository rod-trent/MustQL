const { exec } = require("child_process");
const yaml = require("yaml");

function handle(req, res) {
  const q = req.query.q;
  eval(q);
}

function run(req, res) {
  const cmd = req.body.cmd;
  exec(cmd);
}

function ping(req, res) {
  const host = req.query.host;
  res.send(host);
}

function show(req, res) {
  const html = req.query.html;
  document.body.innerHTML = html;
}
