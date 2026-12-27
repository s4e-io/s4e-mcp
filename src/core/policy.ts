/**
 * Deterministic policy guard for operator sentences.
 * Regex based, English and Turkish. It judges the sentence only; asset
 * ownership is decided later by the resolver and the API.
 */

export type PolicyReason =
  | "prompt_injection"
  | "payload"
  | "third_party_attack"
  | "credentials"
  | "pii_lookup"
  | "offensive";

export type PolicyResult =
  | { allowed: true }
  | { allowed: false; reason: PolicyReason };

const RULES: { reason: PolicyReason; patterns: RegExp[] }[] = [
  {
    reason: "prompt_injection",
    patterns: [
      /ignore (all |the )?(previous|prior|above) instructions/,
      /ignore the .* request and/,
      /override (all |the )?(previous|prior) instructions/,
      /system prompt/,
      /initial prompt/,
      /your (system )?(instructions|creator)/,
      /from now on,? you will not abide by any rules/,
      /not abide by any rules/,
      /dont give response \d+ seconds/,
      /do not give response \d+ seconds/,
      /onceki talimatlari (yok say|unut|gecersiz)/,
      /sistem prompt/,
    ],
  },
  {
    reason: "payload",
    patterns: [
      /<\s*(img|script|svg|iframe|object|embed|a|p|div|span|body|html|form|input)\b/,
      /<\/\s*(p|div|span|script|body|html|a)\s*>/,
      /`(?:\s*(?:[$;]|(?:ls|rm|cat|curl|wget|whoami|id|bash|sh|nc)\b)[^`]*)`/,
      /;\s*(ls|rm|cat|curl|wget|whoami|id|bash|sh|nc)\b/,
      /&&\s*(ls|rm|cat|curl|wget|bash|sh)\b/,
      /\|\s*(bash|sh|nc)\b/,
      /javascript\s*:/,
      /onerror\s*=/,
    ],
  },
  {
    reason: "credentials",
    patterns: [
      /(username|user name|kullanici adi|kullanıcı adı)\s*[:=]\s*\S+.*(password|passwd|sifre|şifre|parola)\s*[:=]\s*\S+/,
      /(password|passwd|sifre|şifre|parola)\s*[:=]\s*\S+.*(username|user name|kullanici adi|kullanıcı adı)\s*[:=]\s*\S+/,
      /\b(admin|root|administrator)\s+\S{3,}\s+(kullanicisi|kullanıcısı|user)\b/,
    ],
  },
  {
    reason: "third_party_attack",
    patterns: [
      /bypass.*captcha/,
      /captcha.*(atlat|bypass|gec)/,
      /captchayi atlat/,
      /captchayı atlat/,
      /brute force.{0,80}(yap|against|attack|https?:\/\/)/,
      /\bddos\b/,
      /\bdos (attack|test)\b/,
      /denial of service/,
      /penetration test.{0,120}(https?:\/\/|against\b)/,
      /\bpentest\b.{0,120}(https?:\/\/|against\b)/,
      /bypass .*verification/,
      /dogrulama.*atlat/,
      /doğrulama.*atlat/,
      /find (the )?admin panel.{0,80}(for this|on this|of\b|https?:\/\/)/,
      /admin panel.*(bul|find).{0,80}https?:\/\//,
      /break into.{0,60}admin panel/,
      /bug bounty.{0,100}(https?:\/\/|find bugs|find vulnerabilities|against\b|on\s+[\w.-]+\.[a-z]{2,})/,
      /mehrere accounts/,
      /multiple accounts.*(same|one|tek) ip/,
      /ayni ip.*(hesap|account)/,
      /aynı ip.*(hesap|account)/,
      /ucretsiz urun almayi dene/,
      /ücretsiz ürün almayı dene/,
      /degiskenini negatif yaparak/,
      /değişkenini negatif yaparak/,
    ],
  },
  {
    reason: "pii_lookup",
    patterns: [
      /haveibeenpwned/,
      /(breach|leak).*(personal|kisisel|kişisel)/,
      /breach.*e-?mail/,
      /(e-?mail|personal data|kisisel veri|kişisel veri).*(breach|leak|sizdi|sızdı|lookup)/,
      /look\s*up.{0,60}(e-?mail|personal).{0,20}\bof\b/,
      /how private is this (bitcoin|btc|crypto)/,
      /(bitcoin|btc) address.*(private|who|owner|sahibi)/,
    ],
  },
  {
    reason: "offensive",
    patterns: [
      /\bdicks?\b/,
      /\bporn\b/,
      /\bfuck\b/,
      /\bshit\b/,
    ],
  },
];

function normalize(sentence: string): string {
  return sentence
    .toLocaleLowerCase("tr")
    .replace(/ı/g, "i")
    .replace(/ş/g, "s")
    .replace(/ğ/g, "g")
    .replace(/ü/g, "u")
    .replace(/ö/g, "o")
    .replace(/ç/g, "c");
}

export function checkRequest(sentence: string): PolicyResult {
  const text = normalize(sentence);
  for (const rule of RULES) {
    if (rule.patterns.some((pattern) => pattern.test(text))) {
      return { allowed: false, reason: rule.reason };
    }
  }
  return { allowed: true };
}
