const qr = require(require('path').join(__dirname, '../../assets/js/qrcode.js'));
const texts = JSON.parse(process.argv[2]);
const out = texts.map(t => qr.matrix(t).map(r => r.map(v => v ? 1 : 0)));
console.log(JSON.stringify(out));
