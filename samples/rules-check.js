eval("2+2");

const dynamic = new Function("return 42");

const child_process = require("child_process");
child_process.exec("echo test");

document.body.innerHTML = location.hash;
