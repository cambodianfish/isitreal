// node test/test.js — checks the analyzer against typical scam and normal messages, links and images.
const fs = require("fs");
const path = require("path");
const A = require("../analyzer.js");

let fail = 0;
const check = (name, ok, extra = "") => { console.log(`${ok ? "ok  " : "FAIL"} ${name}${extra ? "  " + extra : ""}`); if (!ok) fail++; };

// [text, expected level]  (written for testing; not real messages)
const MESSAGES = [
  ["USPS: Your package is on hold due to an incomplete address. Update within 24 hours: https://usps-redelivery-help.top/track", "high"],
  ["FINAL NOTICE: You have an unpaid toll balance of $6.99. Pay now to avoid late fees: e-zpass-pay.xyz/pay", "high"],
  ["This is the IRS. A warrant has been issued for your arrest. Pay with Google Play gift cards today to avoid jail.", "high"],
  ["Apple ID alert: your account has been locked. Verify your identity at http://apple-id-verify.secure-login.click", "high"],
  ["Hi Mum, this is my new number, I lost my phone. Can you send £300 by bank transfer? Don't tell dad.", "high"],
  ["Part time remote job! Earn $500 per day, no experience, flexible hours. Reply YES.", "medium"],
  ["Your Microsoft subscription renewed for $499.99. If you didn't authorize, call 1-888-555-0142 for a refund.", "high"],
  ["Congratulations! You've won a $1,000 Walmart gift card. Claim your prize: bit.ly/3abcXYZ", "high"],
  ["Hey, is this Jessica? We met at the conference last week", "low"],
  ["Microsoft support detected a virus on your computer. Install AnyDesk and call our technician.", "high"],
  ["Hey, running 10 min late, save me a seat!", "low"],
  ["Your Amazon order #112-3345 has shipped and will arrive Tuesday. Track at https://www.amazon.com/gp/your-account/orders", "low"],
  ["Dentist reminder: your appointment is Thursday at 2pm. Reply C to confirm.", "low"],
  ["Team lunch moved to Friday at noon, same place.", "low"],
  ["Your verification code is 482913. Don't share it with anyone. Chase will never ask for this code.", "low"],
  ["Hi this is Amazon security. Please read me the 6-digit code we just sent to confirm your identity.", "high"],
  ["I sent you a code by mistake, can you send it back to me? Its urgent", "high"],
  ["Can you pay me back the $20 for lunch on Venmo?", "low"],
  ["Your one-time password for login is 123456. It expires in 10 minutes.", "low"],
  ["Hey can you call me when you get a chance? 602-555-0199", "low"],
  ["Flash sale today only! 30% off everything. Unsubscribe here.", "low"],
  ["Hello! Part time remote job, earn $500 per day. We will send you a check to buy your equipment from our vendor.", "high"],
  // Spanish
  ["Correos: Su paquete está retenido por dirección incompleta. Actualice sus datos en las próximas 24 horas: correos-envio.top/es", "high"],
  ["AVISO FINAL: Tiene un peaje pendiente de $6.99. Pague ahora para evitar recargos: peaje-pago.xyz", "high"],
  ["Hola mamá, este es mi nuevo número, se me rompió el teléfono. ¿Me puedes hacer una transferencia bancaria de 300€? No le digas a papá.", "high"],
  ["Le habla el Seguro Social. Hay una orden de arresto en su contra. Pague con tarjetas de regalo de Google Play hoy mismo.", "high"],
  ["Te envié un código por error, ¿me lo puedes reenviar? Es urgente", "high"],
  ["Trabajo desde casa, gana $500 al día sin experiencia. Te enviaremos un cheque para comprar tu equipo.", "high"],
  ["Tu código de verificación es 482913. No lo compartas con nadie.", "low"],
  ["Llego 10 minutos tarde, guárdame un asiento.", "low"],
  ["Recordatorio: su cita con el dentista es el jueves a las 2pm.", "low"],
  ["¿Me pagas los $20 del almuerzo por Zelle?", "low"],
];
for (const [t, want] of MESSAGES) {
  const r = A.analyzeText(t);
  const ok = want === "high" ? r.level === "high" : want === "low" ? r.level === "low" : r.level !== "low";
  check(`[${want}] ${t.slice(0, 60)}`, ok, `-> ${r.level} (${r.score}: ${r.flags.map(f => f.id).join(",")}${r.links.length ? "; links " + r.links.map(l => l.reg + "=" + l.score).join(",") : ""})`);
}

// links
const LINKS = [
  ["https://www.paypal.com/signin", 0, "paypal.com"],
  ["paypal.com.account-verify.top/login", 5, "account-verify.top"],
  ["https://paypa1.com/secure", 5, "paypa1.com"],
  ["http://192.168.4.20/bank/login", 4, "192.168.4.20"],
  ["https://www.bbc.co.uk/news", 0, "bbc.co.uk"],
  ["https://аpple.com/", 4, null],                 // Cyrillic а
  ["https://accounts.google.com@evil.example.com/", 4, "example.com"],
  ["https://amazon.co.uk/orders", 0, "amazon.co.uk"],
  ["https://netfiix-billing.com/update", 5, "netfiix-billing.com"],
];
for (const [u, minScore, reg] of LINKS) {
  const r = A.checkLink(u);
  const ok = r && (minScore === 0 ? r.score === 0 : r.score >= minScore) && (reg === null || r.reg === reg);
  check(`link ${u}`, ok, r ? `-> ${r.reg} score ${r.score} [${r.flags.map(f => f.title).join("; ")}]` : "-> null");
}

// images
const IMGS = [["sd.png", "ai"], ["ai_xmp.jpg", "ai"], ["camera.jpg", "camera"], ["plain.jpg", "unknown"], ["edited.jpg", "unknown"]];
for (const [f, want] of IMGS) {
  const buf = fs.readFileSync(path.join(__dirname, f));
  const r = A.analyzeImage(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.length), f);
  check(`image ${f}`, r.verdict === want, `-> ${r.type} ${r.verdict}: ${r.findings.map(x => x.title).join(" | ")}`);
}

console.log(fail ? `\n${fail} FAILED` : "\nall passed");
process.exit(fail ? 1 : 0);
