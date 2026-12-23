// Is It Real: scam, phishing and AI-image checks that run entirely on the device.
// Pure functions, no network. Used by index.html and by test.js (node).
(function (root) {
  "use strict";

  // ---------- message red flags ----------
  // [id, weight, title, why, regex]
  const RULES = [
    ["urgency", 2, "Pressure to act fast", "Scammers rush you so you don't stop to check.",
      /\b(act now|immediately|urgent(ly)?|within (24|48|12) ?(hours|hrs)|today only|final (notice|warning|reminder)|last chance|expires? (today|soon|in)|right away|as soon as possible|asap|time[- ]sensitive)\b/i],
    ["suspend", 3, "Threat that an account will be closed or locked", "Real companies rarely lock you out by text; this is a classic phishing hook.",
      /\b(account|card|service|access|apple id|profile)\b.{0,40}\b(suspend(ed)?|lock(ed)?|disabled|deactivat(ed|ion)|restricted|terminated|on hold|blocked|frozen)\b|\b(suspend(ed)?|lock(ed)?|restricted|frozen)\b.{0,40}\b(account|card|access)\b/i],
    ["giftcard", 5, "Asks for gift cards, crypto or wire transfer", "No real government agency or company takes payment in gift cards or crypto. This is almost always a scam.",
      /\b(gift ?cards?|itunes card|google play card|steam card|bitcoin|btc|crypto(currency)?|usdt|tether|wire (transfer|the money)|western union|moneygram|bitcoin atm|crypto atm)\b/i],
    ["p2p", 2, "Asks you to pay by Zelle, Venmo or Cash App", "Payments through these apps are like cash: once sent, they're very hard to get back.",
      /\b(zelle|venmo|cash ?app|cashapp|paypal friends)\b.{0,60}\b(send|pay|payment|transfer|refund)\b|\b(send|pay|transfer)\b.{0,60}\b(zelle|venmo|cash ?app)\b/i],
    ["creds", 4, "Asks for a password, code or account number", "Never share a verification code, password, PIN or full account number. Real companies don't ask for these by message.",
      /\b(verification code|one[- ]time (code|password|passcode)|otp|security code|6[- ]digit code|passcode|password|pin( number)?|social security( number)?|ssn|routing number|account number|login details|sign[- ]in details|confirm your (identity|details|information))\b/i],
    ["link-verify", 2, "Asks you to click a link to verify, update or pay", "Go to the company's website or app yourself instead of tapping a link in a message.",
      /\b(click|tap|visit|follow|open)\b.{0,40}\b(link|below|here|url)\b|\b(verify|update|confirm|validate|reactivate|unlock)\b.{0,30}\b(account|payment|information|details|identity|address)\b/i],
    ["package", 3, "Delivery problem or redelivery fee", "Fake 'your package is held' texts are among the most common scams. Check tracking on the carrier's real site.",
      /\b(package|parcel|shipment|delivery)\b.{0,60}\b(held|on hold|failed|unable|could not|couldn't|pending|suspended|returned|incomplete address|address (is )?(incorrect|incomplete))\b|\bredeliver(y)? fee\b|\bcustoms fee\b/i],
    ["toll", 4, "Unpaid toll or traffic fine by text", "Toll-road and fine 'smishing' texts are very common. Toll agencies and courts don't demand payment through a text link.",
      /\b(unpaid|outstanding|overdue)\b.{0,30}\b(toll|tolls|fine|ticket|parking|e-?z ?pass|sunpass|fastrak|txtag)\b|\b(toll|e-?z ?pass|sunpass|fastrak)\b.{0,40}\b(balance|due|pay|fee|penalt)/i],
    ["gov", 3, "Claims to be the government, police or a court", "Agencies like the IRS, Social Security or police don't threaten arrest or demand payment by phone, text or email.",
      /\b(irs|internal revenue|social security administration|ssa|medicare|homeland security|fbi|police|sheriff|court|warrant|customs|hmrc|cra|tax (office|department)|department of (revenue|motor vehicles)|dmv)\b/i],
    ["threat", 3, "Threats of arrest, lawsuit or penalties", "Fear is a tool. Real legal matters arrive by official mail, not a surprise text or call demanding payment.",
      /\b(arrest(ed)?|warrant|lawsuit|legal action|prosecut(e|ion)|jail|deport(ed|ation)?|penalt(y|ies)|late fees?|collections? agency|criminal (charges|case))\b/i],
    ["prize", 4, "You've won a prize, lottery or inheritance", "If you didn't enter, you didn't win. Fees to 'release' winnings are the scam.",
      /\b(you('ve| have)? won|winner|congratulations.{0,30}(selected|won|chosen)|lottery|sweepstakes|jackpot|inheritance|unclaimed (funds|money|prize)|claim your (prize|reward|gift))\b/i],
    ["job", 3, "Too-easy job offer", "Fake jobs promise high pay for little work, hire without an interview, or send a check for you to buy equipment.",
      /\b(work from home|remote (job|position|opportunity)|part[- ]time)\b.{0,80}\b(\$\s?\d{2,4}\s?(\/|per|a) ?(day|hour|hr)|daily pay|no experience|flexible hours)\b|\b(earn|make)\s?\$\s?\d{3,}.{0,20}(day|week|daily)|\b(send you a check|deposit the check|buy (your )?(equipment|supplies))\b|\b(task|tasks)\b.{0,40}\b(commission|recharge|top[- ]up)\b/i],
    ["family", 4, "Family emergency or new number", "'Hi Mum, this is my new number' and 'grandson in jail' scams pretend to be family. Call the person on the number you already have.",
      /\b(hi (mom|mum|dad|grandma|grandpa)|this is my new number|new phone number|lost my phone|in jail|need bail|been arrested|had an accident).{0,80}|\b(grandson|granddaughter|nephew|niece)\b.{0,40}\b(trouble|jail|hospital|money)\b/i],
    ["secret", 3, "Tells you to keep it secret", "Being told not to tell your bank or family is a major warning sign.",
      /\b(don'?t|do not|never) (tell|inform|mention|contact)\b.{0,30}\b(anyone|bank|family|police|friends|mum|mom|dad|parents|husband|wife|partner)\b|\bkeep (this|it) (a secret|confidential|between us)\b/i],
    ["techsupport", 4, "Fake virus warning or tech support", "Pop-ups and messages saying your device is infected and to call a number are scams. Microsoft and Apple don't contact you this way.",
      /\b(virus|malware|hacked|compromised|infected|trojan|spyware)\b.{0,60}\b(call|contact|support|technician|helpline)\b|\b(microsoft|apple|windows|norton|mcafee|geek squad)\b.{0,40}\b(support|refund|renewal|subscription)\b.{0,60}\b(call|\d{3}[\s.-]\d{3}[\s.-]\d{4})/i],
    ["refund", 3, "Unexpected charge or refund", "Fake invoices and 'you were charged $499' messages push you to call a scammer for a 'refund'.",
      /\b(you (have been|were) (charged|billed)|order (confirmation|#)|invoice|subscription (renewal|renewed)|auto[- ]renew(al)?|refund)\b.{0,80}\b(\$\s?\d{2,}|call|contact|cancel)\b/i],
    ["invest", 4, "Guaranteed or huge investment returns", "Nobody can guarantee returns. Crypto 'mentors' and trading groups are a leading cause of large losses.",
      /\b(guaranteed (returns?|profit|income)|risk[- ]free (investment|profit)|double your (money|investment)|\d{2,3}% (return|profit|roi)|trading (platform|signals|mentor)|forex|investment opportunity)\b/i],
    ["wrongnumber", 2, "Friendly 'wrong number' opener", "A chatty message to the wrong person is often the start of a romance or investment scam.",
      /^(hi|hello|hey)[,!\s]+(is this|are you)\b|\bsorry,? (wrong number|i think i have the wrong)\b|\bis this [A-Z][a-z]+\?/im],
    ["romance", 3, "Online relationship asking for money", "Someone you've only met online asking for money, travel costs or help with fees is a romance scam pattern.",
      /\b(my love|my dear|darling|sweetheart|honey)\b.{0,120}\b(money|send|pay|fee|ticket|visa|hospital|customs)\b/i],
    ["generic", 1, "Generic greeting", "Real companies usually use your name. 'Dear customer' messages are often sent to thousands.",
      /\b(dear (customer|user|client|member|valued|sir|madam|account holder)|hello (customer|user))\b/i],
    ["callnow", 2, "Pushes you to call a number in the message", "Look up the company's real number yourself instead of calling one given in an unexpected message.",
      /\b(call|contact|reach)\b.{0,30}(\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}/i],
    ["fakecheck", 4, "Sends you a check to buy equipment or pass money on", "The fake check scam: the check bounces days later, after you've sent your own money on. No real employer works this way.",
      /\b(send you a check|mail you a check|deposit the check|cash the check|mobile deposit)\b.{0,80}\b(buy|purchase|send|transfer|equipment|supplies|vendor|refund the difference)\b|\b(buy|purchase) (your )?(equipment|supplies|laptop) from (our|the|a) (vendor|supplier)\b/i],
    ["money", 2, "Asks you to send money", "Any unexpected request for money deserves a phone call to the person, on a number you already know.",
      /\b(send|transfer|lend|wire|pay)\b.{0,20}(£|\$|€|₹)\s?\d|\b(bank transfer|send (me )?money|transfer (the )?(money|funds))\b/i],
    ["remote", 5, "Asks you to install remote-access software", "Apps like AnyDesk or TeamViewer give a stranger full control of your device and bank logins.",
      /\b(anydesk|teamviewer|ultraviewer|logmein|rustdesk|screen ?connect|quick ?assist|remote access|share your screen)\b/i],
  ];


  // Spanish patterns for the same rules (detection works whatever language the screen uses)
  const W = src => new RegExp(`(?<![\\p{L}\\d])(?:${src})(?![\\p{L}\\d])`, "iu");
  const RULES_ES = {
    urgency: W("urgente|inmediatamente|de inmediato|en las próximas (?:24|48|12) horas|dentro de (?:24|48|12) horas|último aviso|aviso final|última oportunidad|hoy mismo|lo antes posible|vence hoy"),
    suspend: W("(?:cuenta|tarjeta|acceso|servicio)[^.]{0,40}(?:suspendid[ao]|bloquead[ao]|desactivad[ao]|restringid[ao]|cancelad[ao]|congelad[ao])|(?:suspendid[ao]|bloquead[ao])[^.]{0,30}(?:cuenta|tarjeta)"),
    giftcard: W("tarjetas? de regalo|tarjetas? (?:de )?(?:google play|itunes|steam|amazon)|bitcoin|criptomonedas?|cripto|usdt|western union|moneygram|cajero de bitcoin"),
    p2p: W("(?:zelle|venmo|cash ?app|bizum)[^.]{0,60}(?:env[ií]a|enviar|pago|pagar|transferir|reembolso)|(?:env[ií]a|pagar|transfiere)[^.]{0,60}(?:zelle|venmo|cash ?app|bizum)"),
    creds: W("código de verificación|código de seguridad|contraseña|clave de acceso|número de seguro social|número de cuenta|datos bancarios|datos de acceso|confirm[ea] (?:su|tu) identidad"),
    "link-verify": W("(?:haga|haz) clic|pulse aquí|pulsa aquí|toque el enlace|toca el enlace|ingrese aquí|(?:verifique|verifica|actualice|actualiza|confirme|confirma|valide|valida|reactive|reactiva)[^.]{0,30}(?:cuenta|pago|datos|información|identidad|dirección)"),
    package: W("(?:paquete|envío|pedido)[^.]{0,60}(?:retenido|en espera|no (?:se )?pudo (?:ser )?entregar|pendiente|devuelto|dirección incompleta|dirección incorrecta)|tarifa de reenvío|tasa de aduana"),
    toll: W("(?:peaje|multa|infracción|estacionamiento)[^.]{0,40}(?:pendiente|impag[ao]|vencid[ao]|pagar|saldo)"),
    gov: W("hacienda|agencia tributaria|seguro social|policía|guardia civil|juzgado|tribunal|orden de arresto|aduanas|inmigración|migración|dgt|sat"),
    threat: W("arresto|detenid[ao]|orden de captura|demanda|acción legal|cárcel|deportación|deportad[ao]|recargos?|antecedentes penales"),
    prize: W("(?:ha|has|usted ha) ganado|ganador|felicidades|felicitaciones|lotería|sorteo|herencia|reclam[ae] (?:su|tu) premio"),
    job: W("trabajo desde casa|empleo remoto|(?:gana|ganar) \\$?\\s?\\d{3,}[^.]{0,20}(?:al día|por día|diarios|a la semana)|sin experiencia[^.]{0,40}(?:\\$|al día|por día)|le enviaremos un cheque|te enviaremos un cheque|comprar (?:su |tu )?equipo"),
    family: W("hola (?:mamá|mami|papá|papi|abuela|abuelo)|este es mi (?:nuevo )?número|mi nuevo número|perdí mi (?:teléfono|celular|móvil)|se me rompió el (?:teléfono|celular|móvil)|estoy en la cárcel|necesito (?:una )?fianza|tuve un accidente"),
    secret: W("no (?:le )?(?:digas|diga|cuentes|cuente|avises|avise)[^.]{0,25}(?:nadie|banco|familia|policía|mamá|papá)|mantenlo en secreto|que quede entre nosotros"),
    techsupport: W("(?:virus|malware|hackead[ao]|comprometid[ao]|infectad[ao])[^.]{0,60}(?:llame|llama|contacte|contacta|soporte|técnico)"),
    refund: W("(?:se le ha cobrado|se te ha cobrado|factura|suscripción renovada|renovación automática|reembolso)[^.]{0,80}(?:\\$|€|llame|llama|cancelar)"),
    invest: W("rentabilidad garantizada|ganancias garantizadas|inversión sin riesgo|duplica(?:r)? (?:tu|su) dinero|\\d{2,3} ?% de (?:rentabilidad|ganancia)|plataforma de inversión|oportunidad de inversión"),
    wrongnumber: W("perdón,? (?:número equivocado|me equivoqué de número)|(?:hola|buenas)[,!\\s]+(?:eres|es usted) [A-ZÁÉÍÓÚ][a-záéíóú]+\\?"),
    romance: W("(?:mi amor|cariño|querida?|corazón)[^]{0,120}(?:dinero|enviar|pagar|boleto|visa|hospital|aduana)"),
    generic: W("estimad[oa] cliente|estimad[oa] usuari[oa]|querid[oa] cliente"),
    callnow: W("(?:llame|llama|comuníquese|contacte)[^.]{0,30}\\d{3}[\\s.-]\\d{3}[\\s.-]\\d{4}"),
    money: W("(?:envíame|envía|mándame|manda|transfiere|transfiéreme|préstame)[^.]{0,20}(?:€|\\$|£)\\s?\\d|transferencia bancaria|envíame dinero|mándame dinero"),
    fakecheck: W("(?:le|te) (?:enviaremos|mandaremos) un cheque|deposit[ae] el cheque|cobr[ae] el cheque[^.]{0,60}(?:compr|envi|transfer)"),
    remote: W("acceso remoto|compart(?:ir|a|e) (?:su|tu) pantalla"),
  };

  // Portuguese (Brazil and Portugal)
  const RULES_PT = {
    urgency: W("urgente|imediatamente|nas próximas (?:24|48|12) horas|em até (?:24|48|12) horas|último aviso|aviso final|última chance|última oportunidade|hoje mesmo|o quanto antes|vence hoje"),
    suspend: W("(?:conta|cartão|acesso|serviço|cpf)[^.]{0,40}(?:suspens[ao]|bloquead[ao]|desativad[ao]|restrit[ao]|cancelad[ao]|irregular)|(?:suspens[ao]|bloquead[ao])[^.]{0,30}(?:conta|cartão)"),
    giftcard: W("cartões? (?:de )?presente|gift ?card|cartões? (?:google play|itunes|steam)|bitcoin|criptomoedas?|cripto|usdt|western union|moneygram"),
    p2p: W("pix[^.]{0,60}(?:envi|pag|transfer|chave)|(?:envi[ae]|fa[çz]a|pague|transfira)[^.]{0,40}(?:um )?pix|chave pix|(?:zelle|venmo|mb way)[^.]{0,60}(?:envi|pag|transfer)"),
    creds: W("código de verificação|código de segurança|senha|número do cartão|dados bancários|dados de acesso|token|confirm[ea] (?:sua|seus) (?:identidade|dados)"),
    "link-verify": W("clique (?:aqui|no link)|toque no link|acesse o link|acesse agora|(?:verifique|atualize|confirme|regularize|valide|reative)[^.]{0,30}(?:conta|pagamento|dados|cadastro|identidade|endereço)"),
    package: W("(?:encomenda|pacote|pedido|objeto|entrega)[^.]{0,60}(?:retid[ao]|aguardando|não (?:pôde|foi possível) (?:ser )?entregue|pendente|devolvid[ao]|endereço incompleto|taxa)|taxa de reentrega|taxa alfandegária|taxa de importação"),
    toll: W("(?:pedágio|multa|infração|portagem)[^.]{0,40}(?:pendente|em aberto|vencid[ao]|pagar|débito)"),
    gov: W("receita federal|detran|polícia federal|polícia|tribunal|justiça federal|inss|gov\\.br|serasa|finanças|autoridade tributária|alfândega"),
    threat: W("prisão|mandado de prisão|processo judicial|ação judicial|bloqueio judicial|nome sujo|multa de|cadeia|deportação|antecedentes criminais"),
    prize: W("(?:você|voce) (?:ganhou|foi sorteado)|ganhador|parabéns[^.]{0,40}(?:selecionad|sortead|ganh)|sorteio|loteria|herança|resgate (?:seu|o) prêmio"),
    job: W("trabalho em casa|trabalho remoto|ganhe r?\\$?\\s?\\d{3,}[^.]{0,20}(?:por dia|ao dia|por semana)|sem experiência[^.]{0,40}(?:r\\$|por dia)|curtir vídeos|avaliar produtos[^.]{0,40}(?:ganh|comiss)|tarefas?[^.]{0,40}comissão"),
    family: W("oi (?:mãe|mae|pai|vó|vô|filh[oa])|esse é meu (?:novo )?número|este é o meu (?:novo )?número|meu número novo|troquei de número|perdi (?:meu|o) celular|meu celular (?:quebrou|caiu)|sofri um acidente"),
    secret: W("não (?:conte|fale|diga)[^.]{0,25}(?:ninguém|banco|família|polícia|mãe|pai)|é segredo|fica entre nós"),
    techsupport: W("(?:vírus|malware|hackead[ao]|invadid[ao]|infectad[ao])[^.]{0,60}(?:ligue|contate|suporte|técnico)"),
    refund: W("(?:compra aprovada|cobrança de|foi cobrado|fatura|assinatura renovada|reembolso|estorno)[^.]{0,80}(?:r\\$|\\$|€|ligue|cancelar)"),
    invest: W("rendimento garantido|lucro garantido|retorno garantido|investimento sem risco|dobr(?:e|ar) (?:seu|o) dinheiro|\\d{2,3} ?% (?:de lucro|ao dia|ao mês)|plataforma de investimento|oportunidade de investimento"),
    wrongnumber: W("desculpe,? (?:número errado|foi engano)|(?:oi|olá)[,!\\s]+(?:é|você é) (?:a |o )?[A-ZÁÉÍÓÚ][a-záéíóú]+\\?"),
    romance: W("(?:meu amor|querid[oa]|amor da minha vida)[^]{0,120}(?:dinheiro|enviar|pagar|passagem|visto|hospital|alfândega)"),
    generic: W("prezad[oa] cliente|caro cliente|car[oa] usuári[oa]"),
    callnow: W("(?:ligue|entre em contato|contate)[^.]{0,30}(?:0800|\\(?\\d{2}\\)?)[\\s.-]?\\d{4,5}[\\s.-]?\\d{4}"),
    money: W("(?:me (?:envia|manda|empresta|transfere)|envie|mande|transfira)[^.]{0,20}(?:r\\$|€|\\$)\\s?\\d|transferência bancária|me manda dinheiro|preciso de dinheiro"),
    fakecheck: W("(?:enviaremos|mandaremos) um cheque|deposite o cheque"),
    remote: W("acesso remoto|compartilh(?:e|ar) (?:sua|a) tela|partilh(?:e|ar) o ecrã"),
  };

  // French
  const RULES_FR = {
    urgency: W("urgent|immédiatement|sous (?:24|48|12) ?h(?:eures)?|dans les (?:24|48|12) (?:prochaines )?heures|dernier avis|dernier rappel|avis final|dernière chance|aujourd'hui seulement|dès que possible|expire aujourd'hui"),
    suspend: W("(?:compte|carte|accès|service|abonnement)[^.]{0,40}(?:suspendu|bloqué|désactivé|restreint|résilié|gelé)e?s?|(?:suspendu|bloqué)e?[^.]{0,30}(?:compte|carte)"),
    giftcard: W("cartes? cadeaux?|carte (?:google play|itunes|steam|amazon)|coupons? (?:pcs|neosurf|transcash)|pcs mastercard|neosurf|transcash|bitcoin|crypto(?:monnaie)?s?|usdt|western union|moneygram|mandat cash"),
    p2p: W("(?:paylib|wero|lydia|zelle|venmo|interac)[^.]{0,60}(?:envo|pai|virement|transf)|virement instantané"),
    creds: W("code de (?:vérification|sécurité|confirmation)|mot de passe|identifiants?|numéro de carte|coordonnées bancaires|rib|cryptogramme|confirme[zr] (?:votre|ton) identité"),
    "link-verify": W("cliquez (?:ici|sur le lien)|clique ici|appuyez sur le lien|(?:vérifie[zr]|mette[zr] à jour|confirme[zr]|valide[zr]|régularise[zr]|réactive[zr])[^.]{0,30}(?:compte|paiement|données|informations|identité|adresse|dossier)"),
    package: W("(?:colis|envoi|commande|livraison)[^.]{0,60}(?:en attente|retenu|bloqué|n'a pas pu être livré|adresse incomplète|frais|en souffrance|retourné)|frais de (?:réexpédition|livraison|douane) (?:de|impayés)|frais de douane"),
    toll: W("(?:péage|amende|contravention|infraction|stationnement)[^.]{0,40}(?:impayée?|en attente|majorée|à régler|payer|solde)|antai"),
    gov: W("impôts|trésor public|dgfip|ameli|assurance maladie|caf|ants|police|gendarmerie|tribunal|huissier|douanes?|préfecture|france travail|arc canada"),
    threat: W("arrestation|mandat d'arrêt|poursuites? judiciaires?|plainte|procès|prison|expulsion|majoration|pénalités?|casier judiciaire|saisie"),
    prize: W("vous avez gagné|tu as gagné|gagnant|félicitations[^.]{0,40}(?:sélectionné|gagné|choisi)|loterie|tirage au sort|héritage|réclamez votre (?:prix|cadeau|gain)"),
    job: W("travail à domicile|télétravail|gagnez \\d{3,}\\s?€?[^.]{0,20}(?:par jour|/jour|par semaine)|sans expérience[^.]{0,40}(?:€|par jour)|nous vous enverrons un chèque|acheter (?:votre |le )?matériel|tâches?[^.]{0,40}commission"),
    family: W("(?:coucou|salut|bonjour) (?:maman|papa|mamie|papi)|c'est mon nouveau numéro|voici mon nouveau numéro|j'ai changé de numéro|j'ai perdu mon (?:téléphone|portable)|mon (?:téléphone|portable) est cassé|j'ai eu un accident"),
    secret: W("ne (?:le )?dis (?:rien )?à personne|n'en parle[zs]? (?:à|pas)[^.]{0,25}(?:personne|banque|famille|papa|maman)|ne (?:dites|dis) rien à|garde[zr]? le secret|entre nous"),
    techsupport: W("(?:virus|logiciel malveillant|piraté|compromis|infecté)[^.]{0,60}(?:appelez|contactez|support|technicien|assistance)"),
    refund: W("(?:vous avez été débité|prélèvement de|facture|abonnement renouvelé|renouvellement automatique|remboursement)[^.]{0,80}(?:€|\\$|appelez|annuler)"),
    invest: W("rendement garanti|gains garantis|profit garanti|investissement sans risque|doubler votre argent|\\d{2,3} ?% de (?:rendement|gain|profit)|plateforme d'investissement|opportunité d'investissement"),
    wrongnumber: W("désolée?,? (?:mauvais numéro|je me suis trompée? de numéro)|(?:bonjour|salut)[,!\\s]+(?:c'est|vous êtes|tu es) [A-ZÉÈ][a-zéèêàç]+\\s?\\?"),
    romance: W("(?:mon amour|mon cœur|ma chérie|mon chéri|ma puce)[^]{0,120}(?:argent|envoyer|payer|billet|visa|hôpital|douane)"),
    generic: W("cher client|chère cliente|cher utilisateur|chère utilisatrice|madame, monsieur"),
    callnow: W("(?:appelez|contactez|composez)[^.]{0,30}(?:0\\d(?:[\\s.-]?\\d{2}){4}|\\d{3}[\\s.-]\\d{3}[\\s.-]\\d{4})"),
    money: W("(?:envoie|envoyez|vire|virez|prête|prêtez)[- ]?(?:moi )?[^.]{0,20}(?:€|\\$|£)\\s?\\d|\\d+\\s?€[^.]{0,20}(?:par virement|virement)|virement bancaire|envoie-moi de l'argent"),
    fakecheck: W("(?:nous vous|on t'|je vous) enverr(?:ons|a|ai) un chèque|encaisse[zr]? le chèque|dépose[zr]? le chèque"),
    remote: W("accès à distance|prise en main à distance|partage[zr]? (?:votre|ton) écran"),
  };

  // Chinese (Simplified and Traditional): no spaces between words, so no word boundaries
  const Z = src => new RegExp(src, "iu");
  const RULES_ZH = {
    urgency: Z("紧急|緊急|立即|立刻|马上|馬上|(?:24|48|12)\\s?小时内|(?:24|48|12)\\s?小時內|最后通知|最後通知|最后机会|最後機會|尽快|盡快|今天(?:内|內)?过期|逾期"),
    suspend: Z("(?:账户|帳戶|账号|帳號|银行卡|銀行卡|信用卡|微信|支付宝|支付寶)[^。]{0,20}(?:冻结|凍結|封停|停用|暂停|暫停|限制|注销|註銷|异常|異常)"),
    giftcard: Z("礼品卡|禮品卡|购物卡|購物卡|充值卡|点卡|點卡|比特币|比特幣|加密货币|加密貨幣|虚拟币|虛擬幣|usdt|泰达币|泰達幣|西联汇款|西聯匯款"),
    p2p: Z("(?:微信|支付宝|支付寶|zelle|venmo)[^。]{0,20}(?:转账|轉賬|轉帳|付款|汇款|匯款)|扫码(?:付款|转账)|掃碼(?:付款|轉帳)"),
    creds: Z("验证码|驗證碼|密码|密碼|银行卡号|銀行卡號|身份证号|身份證號|支付密码|支付密碼|安全码|安全碼|cvv"),
    "link-verify": Z("点击(?:链接|此处|下方)|點擊(?:鏈接|連結|此處)|(?:验证|驗證|更新|核实|核實|确认|確認|激活)[^。]{0,15}(?:账户|帳戶|信息|資訊|资料|資料|身份|地址)"),
    package: Z("(?:包裹|快递|快遞|订单|訂單|邮件|郵件)[^。]{0,30}(?:滞留|滯留|扣留|无法(?:投递|派送)|無法(?:投遞|派送)|地址不全|地址不完整|退回|异常|異常)|清关费|清關費|关税|關稅"),
    toll: Z("(?:通行费|通行費|过路费|過路費|罚款|罰款|罚单|罰單|违章|違章)[^。]{0,20}(?:未缴|未繳|逾期|缴纳|繳納|支付|欠费|欠費)"),
    gov: Z("公安局|公安|警察|警方|检察院|檢察院|法院|大使馆|大使館|领事馆|領事館|海关|海關|移民局|税务局|稅務局|国税局|國稅局|社保"),
    threat: Z("逮捕|通缉|通緝|拘留|起诉|起訴|立案|洗钱|洗錢|坐牢|遣返|驱逐出境|驅逐出境|罚金|罰金|涉嫌"),
    prize: Z("恭喜(?:您|你)?(?:中奖|中獎|获得|獲得)|中奖|中獎|抽奖|抽獎|彩票|遗产|遺產|领取(?:奖品|奖金)|領取(?:獎品|獎金)"),
    job: Z("刷单|刷單|兼职[^。]{0,20}(?:日赚|日賺|日结|日結|佣金)|兼職[^。]{0,20}(?:日賺|日結|佣金)|在家(?:工作|赚钱|賺錢)|点赞(?:赚钱|返利)|點讚(?:賺錢|返利)|日赚\\s?\\d{3,}|日賺\\s?\\d{3,}|做任务[^。]{0,20}佣金|做任務[^。]{0,20}佣金"),
    family: Z("(?:妈|媽|爸|奶奶|爷爷|爺爺)[，,!！\\s]*(?:我|这是|這是)[^。]{0,10}(?:新号码|新號碼|换号|換號)|这是我的新号码|這是我的新號碼|我换号了|我換號了|手机(?:丢|坏)了|手機(?:丟|壞)了|出车祸|出車禍"),
    secret: Z("不要告诉|不要告訴|别告诉|別告訴|保密|不要跟(?:任何人|家人|银行|銀行)说"),
    techsupport: Z("(?:病毒|木马|木馬|被黑|被入侵|中毒)[^。]{0,30}(?:致电|致電|联系|聯繫|客服|技术支持|技術支援)"),
    refund: Z("(?:退款|理赔|理賠|扣费|扣費|自动续费|自動續費|会员到期|會員到期)[^。]{0,40}(?:联系|聯繫|客服|致电|致電|取消|关闭|關閉)"),
    invest: Z("稳赚|穩賺|保本|高回报|高回報|零风险|零風險|保证收益|保證收益|内幕消息|內幕消息|带单|帶單|导师|導師|投资群|投資群|\\d{2,3}\\s?%\\s?(?:收益|回报|回報)"),
    wrongnumber: Z("(?:你好|您好)[，,]?\\s?(?:是|请问是|請問是)[^。？?]{1,6}(?:吗|嗎)[？?]|不好意思[，,]?发错了|不好意思[，,]?發錯了"),
    romance: Z("(?:亲爱的|親愛的|宝贝|寶貝)[^]{0,80}(?:钱|錢|转账|轉帳|机票|機票|签证|簽證|医院|醫院|海关|海關)"),
    generic: Z("尊敬的(?:客户|用户|會員|会员|客戶|用戶)"),
    callnow: Z("(?:致电|致電|拨打|撥打|联系|聯繫)[^。]{0,15}\\d{3,4}[\\s-]?\\d{3,4}[\\s-]?\\d{3,4}"),
    money: Z("(?:转|轉|打|借)[^。]{0,6}(?:\\d+|[一二三四五六七八九十百千万萬]+)\\s?(?:元|块|塊|美元|万|萬)|给我转钱|給我轉錢|借我(?:点|點)?钱|借我(?:點)?錢"),
    fakecheck: Z("(?:寄|给你|給你)[^。]{0,6}支票[^。]{0,30}(?:购买|購買|转|轉|设备|設備)"),
    remote: Z("远程(?:控制|协助)|遠端(?:控制|協助)|屏幕共享|螢幕分享|共享屏幕|向日葵|todesk"),
  };
  const RULES_INTL = [RULES_ES, RULES_PT, RULES_FR, RULES_ZH];
  const TASK_SCAM = /\b(tasks?|missions?)\b.{0,40}\b(commission|recharge|top[- ]?up)\b|\b(commission|comissão|commissions?)\b.{0,40}\b(tasks?|tarefas?|tâches?)\b|\btarefas?\b.{0,40}\bcomissão\b|\btâches?\b.{0,40}\bcommission\b|curtir vídeos|刷单|刷單|返佣|做任务|做任務|点赞赚钱|點讚賺錢/iu;

  const SAFE_HINTS = [
    // softer signals that reduce false alarms on ordinary messages
    /\b(unsubscribe|view in browser|privacy policy)\b/i,
  ];

  // ---------- links ----------
  const BRANDS = {
    paypal: ["paypal.com", "paypal.me"], apple: ["apple.com", "icloud.com", "apple.co"], icloud: ["icloud.com", "apple.com"],
    amazon: ["amazon.com", "amazon.co.uk", "amazon.ca", "amazon.de", "amazon.in", "amazon.com.au", "amzn.to", "a.co"],
    microsoft: ["microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com", "aka.ms"], office365: ["office.com", "microsoft.com"],
    outlook: ["outlook.com", "live.com", "microsoft.com"], google: ["google.com", "goo.gl", "youtube.com", "gmail.com"], gmail: ["gmail.com", "google.com"],
    netflix: ["netflix.com"], usps: ["usps.com"], ups: ["ups.com"], fedex: ["fedex.com"], dhl: ["dhl.com", "dhl.de", "dhl.co.uk"],
    royalmail: ["royalmail.com"], canadapost: ["canadapost-postescanada.ca", "canadapost.ca"], auspost: ["auspost.com.au"],
    irs: ["irs.gov"], ssa: ["ssa.gov"], hmrc: ["gov.uk"], chase: ["chase.com"], wellsfargo: ["wellsfargo.com"],
    bankofamerica: ["bankofamerica.com", "bofa.com"], citi: ["citi.com", "citibank.com"], capitalone: ["capitalone.com"],
    coinbase: ["coinbase.com"], binance: ["binance.com"], facebook: ["facebook.com", "fb.com", "fb.me", "meta.com"],
    instagram: ["instagram.com"], whatsapp: ["whatsapp.com", "wa.me"], ebay: ["ebay.com", "ebay.co.uk"], walmart: ["walmart.com"],
    venmo: ["venmo.com"], cashapp: ["cash.app", "cash.me", "squareup.com"], zelle: ["zellepay.com"], docusign: ["docusign.com", "docusign.net"],
    dropbox: ["dropbox.com"], linkedin: ["linkedin.com", "lnkd.in"], verizon: ["verizon.com"], tmobile: ["t-mobile.com"],
    steam: ["steampowered.com", "steamcommunity.com"], roblox: ["roblox.com"], adobe: ["adobe.com"], wetransfer: ["wetransfer.com"],
  };
  const SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc", "rebrand.ly", "t.ly", "s.id", "v.gd", "bl.ink", "short.io", "qrco.de", "linktr.ee"];
  const RISKY_TLDS = ["top", "xyz", "click", "zip", "mov", "icu", "cfd", "sbs", "rest", "cyou", "buzz", "monster", "work", "live", "shop", "online", "site", "info", "vip", "lol", "quest", "country", "loan", "win", "bid", "gq", "tk", "ml", "cf", "ga", "su", "help", "support", "best", "fit", "bond", "pw"];
  const SECOND_LEVEL = new Set(["co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "com.au", "net.au", "org.au", "gov.au", "co.nz", "co.jp", "co.in", "com.br", "com.mx", "co.za", "com.sg", "com.hk", "co.kr", "com.tr", "com.cn", "gc.ca"]);
  const TLDS = "com|net|org|gov|edu|io|co|us|uk|ca|au|de|fr|in|me|info|biz|app|dev|ly|gl|to|ai|ru|cn|top|xyz|click|zip|mov|icu|cfd|sbs|rest|cyou|buzz|monster|work|live|shop|online|site|vip|lol|quest|loan|win|bid|gq|tk|ml|cf|ga|su|help|support|best|fit|bond|pw|cc|tv|ws|link|page|services|net\\.au|com\\.au|co\\.uk";
  const URL_RX = new RegExp(String.raw`\b(?:https?:\/\/[^\s<>"'\])]+|www\.[^\s<>"'\])]+|(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:${TLDS})\b(?:\/[^\s<>"'\])]*)?)`, "gi");

  function registrable(host) {
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith("[")) return host;
    const parts = host.split(".").filter(Boolean);
    if (parts.length <= 2) return parts.join(".");
    const last2 = parts.slice(-2).join(".");
    return SECOND_LEVEL.has(last2) ? parts.slice(-3).join(".") : last2;
  }

  function lev(a, b) {
    if (Math.abs(a.length - b.length) > 2) return 9;
    const d = Array.from({length: a.length + 1}, (_, i) => [i]);
    for (let j = 1; j <= b.length; j++) d[0][j] = j;
    for (let i = 1; i <= a.length; i++)
      for (let j = 1; j <= b.length; j++)
        d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    return d[a.length][b.length];
  }
  const unglyph = s => s.replace(/rn/g, "m").replace(/vv/g, "w").replace(/0/g, "o").replace(/1/g, "l").replace(/3/g, "e").replace(/5/g, "s").replace(/4/g, "a").replace(/7/g, "t").replace(/8/g, "b").replace(/\$/g, "s");

  function isOfficial(reg, brand) {
    return (BRANDS[brand] || []).some(d => reg === d || reg.endsWith("." + d));
  }

  function checkLink(raw) {
    let text = raw.replace(/[.,;:!?]+$/, "");
    let url;
    try { url = new URL(/^https?:\/\//i.test(text) ? text : "http://" + text); } catch (e) { return null; }
    const host = url.hostname.toLowerCase().replace(/\.$/, "");
    const reg = registrable(host);
    const regName = reg.split(".")[0];
    const tld = host.split(".").pop();
    const flags = [];
    const add = (id, w, title, why, vars = {}) => flags.push({id, w, title, why, vars});

    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith("[")) add("ip", 4, "Link is a bare number address", "Real companies use names, not raw IP addresses.");
    if (host.split(".").some(l => l.startsWith("xn--"))) add("punycode", 4, "Link uses look-alike letters", "It contains international characters that can imitate a real name (for example a Cyrillic 'а' instead of 'a').");
    if (url.username || /@/.test(text.replace(/^https?:\/\//i, "").split("/")[0])) add("at", 4, "Link hides its real address with '@'", "Everything before the @ is ignored; the real site is after it.");
    if (SHORTENERS.includes(reg) || SHORTENERS.includes(host)) add("short", 2, "Shortened link", "You can't see where it really goes. Be careful, especially in unexpected messages.");
    if (RISKY_TLDS.includes(tld)) add("tld", 2, `Ending ".${tld}" is common in scams`, "Cheap domain endings like this are used heavily for short-lived scam sites.", {tld});
    if (/^http:\/\//i.test(text)) add("http", 1, "Not a secure (https) link", "Real login and payment pages use https.");

    // brand impersonation: brand name in the address, but not the brand's real domain
    const hay = (host + url.pathname).toLowerCase().replace(/[^a-z0-9]/g, "");
    let impersonates = null;
    for (const b of Object.keys(BRANDS)) {
      if (b.length < 3) continue;
      const inHost = host.replace(/[^a-z0-9]/g, "").includes(b) || (b.length >= 5 && hay.includes(b));
      if (inHost && !isOfficial(reg, b)) { impersonates = b; break; }
    }
    const official = Object.keys(BRANDS).some(b => isOfficial(reg, b));
    if (!impersonates && !official && !/^\d/.test(reg)) {
      // look-alike spelling, checked word by word: paypa1, netfiix-billing, rnicrosoft
      const words = [regName.replace(/-/g, ""), ...regName.split("-")].filter(w => w.length >= 4);
      outer: for (const w of words) {
        const n = unglyph(w).replace(/ii/g, "li");
        for (const b of Object.keys(BRANDS)) {
          if (b.length < 4) continue;
          if ((n !== w && (n === b || n.includes(b))) || (b.length >= 5 && lev(n, b) === 1) || (b.length >= 6 && lev(unglyph(w), b) === 1)) { impersonates = b; break outer; }
        }
      }
    }
    if (impersonates) add("brand", 5, `Pretends to be ${impersonates}`, `The real ${impersonates} sites are ${BRANDS[impersonates].join(", ")}. This link goes to ${reg} instead.`, {brand: impersonates, real: BRANDS[impersonates].join(", "), reg});

    if ((host.replace(/xn--/g, "").match(/-/g) || []).length >= 3) add("dashes", 1, "Lots of dashes in the address", "Long, dashed names like secure-login-verify-account are a common trick.");
    if (host.split(".").length >= 5) add("long", 1, "Very long address", "Extra parts before the real domain can hide where the link goes.");
    if (/\b(login|signin|verify|update|secure|account|wallet|unlock|confirm|billing|payment)\b/i.test(host.replace(/[.-]/g, " ")) && !Object.keys(BRANDS).some(b => isOfficial(reg, b)))
      add("loginwords", 1, "Login or payment words in the address", "Words like 'secure' or 'verify' in a site name are often there to look official.");

    return {raw: text, host, reg, flags, score: flags.reduce((s, f) => s + f.w, 0), official: Object.keys(BRANDS).find(b => isOfficial(reg, b)) || null};
  }

  function findLinks(text) {
    const seen = new Set(), out = [];
    for (const m of text.match(URL_RX) || []) {
      if (/^\S+@\S+$/.test(m)) continue;
      const r = checkLink(m);
      if (r && !seen.has(r.host + r.raw)) { seen.add(r.host + r.raw); out.push(r); }
    }
    return out;
  }

  function analyzeText(text) {
    const t = String(text || "");
    const flags = [];
    for (const [id, w, title, why, rx] of RULES) if (rx.test(t) || RULES_INTL.some(L => L[id] && L[id].test(t))) flags.push({id, w, title, why});
    const drop = id => { const i = flags.findIndex(f => f.id === id); if (i >= 0) flags.splice(i, 1); };
    // a code being delivered to you is normal; someone asking you to share it is the danger
    const delivered = /\b(your|the)\b.{0,30}\b(code|password|passcode|otp)\b.{0,15}\bis:?\s*[A-Z0-9-]{4,10}\b/i.test(t) ||
      W("(?:tu|su|el) (?:código|clave|contraseña)[^.]{0,25}(?:es|:)\\s*[A-Z0-9-]{4,10}").test(t) ||
      W("(?:seu|o) (?:código|token)[^.]{0,25}(?:é|:)\\s*[A-Z0-9-]{4,10}|(?:votre|ton|le) code[^.]{0,25}(?:est|:)\\s*[A-Z0-9-]{4,10}").test(t) ||
      Z("(?:验证码|驗證碼)(?:为|為|是|：|:)\\s*[A-Z0-9]{4,8}").test(t);
    const asks = /(?<!\b(?:don'?t|do not|never|not to)\s)\b(send|share|give|provide|tell|reply with|read (me|out)|forward)\b.{0,30}\b(code|password|pin|passcode|otp|details)\b/i.test(t) ||
      /\b(code|password|passcode|otp)\b.{0,60}(?<!\b(?:don'?t|do not|never|not to)\s)\b(send|forward|text|share|read) (it|that|them)\b/i.test(t) || /\bsent (you )?(a|the|my) code (to you )?by mistake\b/i.test(t) ||
      W("(?<!no )(?<!nunca )(?:envíame|envíamelo|mándame|mándamelo|reenvíame|reenvíamelo|compárteme|dime|dígame|léeme|pásame)[^.]{0,30}(?:código|clave|contraseña|pin)|te (?:envié|mandé) un código por error|(?:código|clave)[^.]{0,60}(?<!no )(?:reenvíamelo|envíamelo|mándamelo|pásamelo)").test(t) ||
      W("(?<!não )(?<!nunca )(?:me (?:envia|manda|passa|fala|diz)|me envie|me passe|me diga|reenvie)[^.]{0,30}(?:código|senha|token)|te mandei um código por engano|enviei um código (?:para você )?por engano").test(t) ||
      W("(?<!ne )(?:envoie|envoyez|renvoie|renvoyez|donne|donnez|dis|dites|transmets|transmettez|communiquez)[- ]?(?:moi|-moi)?[^.]{0,30}(?:le |ce |du )?(?:code|mot de passe)|(?:je t'ai|je vous ai) envoyé un code par erreur").test(t) ||
      Z("(?:把|将|將)?(?:验证码|驗證碼)[^。]{0,10}(?:发给|發給|告诉|告訴|报给|報給|转发|轉發)(?:我|我们|我們)|(?:发|發|告诉|告訴)(?:我|一下)[^。]{0,6}(?:验证码|驗證碼)|验证码发错了|驗證碼發錯了").test(t);
    if (asks) flags.push({id: "sharecode", w: 5, title: "Asks you to share a code or password",
      why: "Anyone asking you to read out or send back a code is trying to get into your account. 'I sent you a code by mistake' is a well-known trick.", });
    if (delivered && !asks) { drop("creds"); if (/\bexpires? in \d+ ?(min|minutes|mins)\b/i.test(t)) drop("urgency"); }
    // "pay me back on Venmo" shouldn't count twice
    if (flags.some(f => f.id === "p2p") && flags.some(f => f.id === "money")) drop("money");
    const links = findLinks(t);
    let score = flags.reduce((s, f) => s + f.w, 0) + links.reduce((s, l) => s + l.score, 0);
    // combinations that are much more telling together
    const has = id => flags.some(f => f.id === id);
    if (links.length && (has("urgency") || has("suspend") || has("package") || has("toll"))) score += 2;
    if (has("gov") && (has("giftcard") || has("threat"))) score += 3;
    // "task" job scams: paid to like videos or rate products, then asked to top up
    if (has("job") && TASK_SCAM.test(t)) score += 4;
    if (SAFE_HINTS.some(r => r.test(t)) && score < 5) score = Math.max(0, score - 1);
    const level = !t.trim() ? "empty" : score >= 7 ? "high" : score >= 3 ? "medium" : "low";
    return {score, level, flags, links};
  }

  // ---------- images ----------
  const GENERATORS = [
    ["Midjourney", /midjourney/i], ["DALL·E / OpenAI", /dall[-·· ]?e|openai|chatgpt/i], ["Stable Diffusion", /stable[- ]?diffusion|stability ai|sdxl/i],
    ["Adobe Firefly", /firefly/i], ["Google Imagen / Gemini", /imagen|gemini|synthid/i], ["Flux", /\bflux(\.1)?\b|black forest labs/i],
    ["Ideogram", /ideogram/i], ["Leonardo.ai", /leonardo\.ai/i], ["NovelAI", /novelai/i], ["Microsoft Designer / Bing", /bing image creator|microsoft designer/i],
    ["ComfyUI", /comfyui|"class_type"/i], ["Stable Diffusion (Automatic1111 settings)", /Steps: \d+, Sampler:/],
  ];
  const EDITORS = [["Photoshop", /photoshop/i], ["Lightroom", /lightroom/i], ["GIMP", /\bgimp\b/i], ["Snapseed", /snapseed/i], ["Canva", /\bcanva\b/i], ["Picsart", /picsart/i], ["Facetune", /facetune/i], ["Affinity Photo", /affinity photo/i]];

  function tiffTags(bytes, start, len) {
    // read Make (0x010F), Model (0x0110), Software (0x0131), DateTime (0x0132) from IFD0
    const dv = new DataView(bytes.buffer, bytes.byteOffset + start, Math.min(len, bytes.length - start));
    const le = dv.getUint16(0) === 0x4949;
    const u16 = o => dv.getUint16(o, le), u32 = o => dv.getUint32(o, le);
    if (u16(2) !== 42) return {};
    const ifd = u32(4), n = u16(ifd), out = {};
    const names = {0x010F: "make", 0x0110: "model", 0x0131: "software", 0x0132: "date"};
    for (let i = 0; i < n && ifd + 2 + i * 12 + 12 <= dv.byteLength; i++) {
      const e = ifd + 2 + i * 12, tag = u16(e), type = u16(e + 2), cnt = u32(e + 4);
      if (!names[tag] || type !== 2) continue;
      const off = cnt <= 4 ? e + 8 : u32(e + 8);
      let s = "";
      for (let k = 0; k < cnt - 1 && off + k < dv.byteLength; k++) s += String.fromCharCode(dv.getUint8(off + k));
      out[names[tag]] = s.replace(/\0+$/, "").trim();
    }
    return out;
  }

  function analyzeImage(buf, name) {
    const bytes = new Uint8Array(buf);
    const head = Array.from(bytes.slice(0, 12)).map(b => b.toString(16).padStart(2, "0")).join("");
    const type = head.startsWith("ffd8") ? "JPEG" : head.startsWith("89504e47") ? "PNG" : head.startsWith("52494646") && head.slice(16, 24) === "57454250" ? "WebP" : head.slice(8, 16) === "66747970" ? "HEIC/AVIF" : "unknown";
    // latin1 view for text-ish metadata (XMP, PNG text chunks, EXIF strings)
    let s = "";
    const lim = Math.min(bytes.length, 4 * 1024 * 1024);
    for (let i = 0; i < lim; i += 65536) s += String.fromCharCode.apply(null, bytes.subarray(i, Math.min(i + 65536, lim)));

    let exif = {};
    if (type === "JPEG") {
      for (let i = 2; i < bytes.length - 4;) {
        if (bytes[i] !== 0xFF) break;
        const marker = bytes[i + 1], len = (bytes[i + 2] << 8) | bytes[i + 3];
        if (marker === 0xE1 && s.substr(i + 4, 6) === "Exif\0\0") { try { exif = tiffTags(bytes, i + 10, len - 8); } catch (e) {} break; }
        if (marker === 0xDA) break;
        i += 2 + len;
      }
    } else {
      const k = s.indexOf("Exif\0\0");
      const t = k >= 0 ? k + 6 : s.search(/II\*\0|MM\0\*/);
      if (t >= 0) { try { exif = tiffTags(bytes, t, bytes.length - t); } catch (e) {} }
    }

    const findings = [];
    const add = (kind, title, why, id = kind, vars = {}) => findings.push({kind, title, why, id, vars});
    const src = (s.match(/DigitalSourceType[^>]{0,40}?(trainedAlgorithmicMedia|compositeWithTrainedAlgorithmicMedia|algorithmicMedia|compositeSynthetic|digitalCapture|digitalArt)/i) || [])[1] ||
                (s.match(/digitalsourcetype\/(trainedAlgorithmicMedia|compositeWithTrainedAlgorithmicMedia|algorithmicMedia|compositeSynthetic|digitalCapture)/i) || [])[1];
    const gens = GENERATORS.filter(([, rx]) => rx.test(s)).map(([n]) => n);
    const c2pa = /c2pa|jumbf|contentauth/i.test(s);
    const editors = EDITORS.filter(([, rx]) => rx.test(s) || rx.test(exif.software || "")).map(([n]) => n);

    if (src && /^trainedAlgorithmicMedia$|^algorithmicMedia$/i.test(src)) add("ai", "Labelled as made by AI", `The file's own metadata says its source is "${src}" (the industry label for AI-generated images).`, "ai-label", {src});
    else if (src && /composite/i.test(src)) add("ai", "Labelled as edited with AI", `The metadata says "${src}": part of the image was made or changed by AI.`, "ai-edit", {src});
    if (gens.length) add("ai", `Mentions an AI image tool: ${gens.join(", ")}`, "The file contains the name or settings of an AI image generator.", "ai-tool", {tools: gens.join(", ")});
    if (c2pa) add("cred", "Has Content Credentials (C2PA)", "This file carries a signed history of how it was made. Check it at contentcredentials.org/verify; this page can't verify the signature.", "c2pa");
    if (exif.make || exif.model) add("camera", `Camera details: ${exif.model && exif.make && exif.model.toLowerCase().startsWith(exif.make.toLowerCase()) ? exif.model : [exif.make, exif.model].filter(Boolean).join(" ")}`, "A camera or phone recorded this. It's a good sign, but camera details can be copied or faked.", "camera", {name: exif.model && exif.make && exif.model.toLowerCase().startsWith(exif.make.toLowerCase()) ? exif.model : [exif.make, exif.model].filter(Boolean).join(" ")});
    if (src && /digitalCapture/i.test(src)) add("camera", "Labelled as a camera capture", "The metadata says it was captured by a camera.", "capture");
    if (editors.length) add("edit", `Edited with ${editors.join(", ")}`, "Editing is normal (cropping, brightness) but means the image isn't straight from the camera.", "edited", {editors: editors.join(", ")});
    if (exif.date) add("info", `Date in file: ${exif.date}`, "When the camera or app says it was created. This can be wrong or changed.", "date", {date: exif.date});
    if (!findings.length) add("none", "No information inside this file", "Most social media and messaging apps strip this data, so this proves nothing either way.", "none");

    const verdict = findings.some(f => f.kind === "ai") ? "ai" : findings.some(f => f.kind === "cred" || f.kind === "camera") ? "camera" : "unknown";
    return {type, name, size: bytes.length, findings, verdict, exif};
  }

  const api = {analyzeText, analyzeImage, checkLink, findLinks, registrable, RULES, RULES_ES, RULES_PT, RULES_FR, RULES_ZH};
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.IsItReal = api;
})(typeof window !== "undefined" ? window : globalThis);
