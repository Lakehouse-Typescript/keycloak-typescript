function calendarDate(year: number, month: number, day: number) {
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  return month >= 1 && month <= 12 && day >= 1 && day <= days[month - 1]!;
}

export function isoDate(value: string) {
  const match = /^(\d{4}|-\d{4,10}|\+\d{5,10})-(\d\d)-(\d\d)$/.exec(value);
  if (!match) return false;
  const year = Number(match[1]);
  return (
    !Object.is(year, -0) &&
    Math.abs(year) <= 999999999 &&
    calendarDate(year, Number(match[2]), Number(match[3]))
  );
}

const patterns = new Map<string, ReturnType<typeof datePattern>>();
function datePattern(locale: string) {
  const options = { dateStyle: 'short', timeZone: 'UTC', calendar: 'gregory' } as const;
  let format: Intl.DateTimeFormat;
  try {
    format = new Intl.DateTimeFormat(locale.replaceAll('_', '-'), options);
  } catch {
    format = new Intl.DateTimeFormat('en', options);
  }
  const digits = new Intl.NumberFormat(format.resolvedOptions().locale, { useGrouping: false });
  const numerals = new Map(Array.from({ length: 10 }, (_, i) => [digits.format(i), String(i)]));
  const parts = format.formatToParts(Date.UTC(2001, 10, 23));
  return { parts, numerals };
}

// Use the locale's component order and separators. Validate calendar days independently of the host time zone.
export function localDate(value: string, locale: string) {
  if (value.length > 96) return false;
  let pattern = patterns.get(locale);
  if (!pattern) {
    pattern = datePattern(locale);
    if (patterns.size === 32) patterns.delete(patterns.keys().next().value!);
    patterns.set(locale, pattern);
  }
  const { parts, numerals } = pattern;
  let text = Array.from(value, (c) => numerals.get(c) ?? c)
    .join('')
    .replace(/[\u200e\u200f\u061c]/g, '');
  let year = 0,
    month = 0,
    day = 0;
  for (const part of parts) {
    if (part.type === 'literal') {
      const separator = part.value.replace(/[\u200e\u200f\u061c]/g, '');
      if (!text.startsWith(separator)) return false;
      text = text.slice(separator.length);
      continue;
    }
    const raw = /^\d{1,9}/.exec(text)?.[0];
    if (!raw) return false;
    text = text.slice(raw.length);
    const number = Number(raw);
    if (part.type === 'day') day = number;
    else if (part.type === 'month') month = number;
    else if (part.type === 'year') {
      year = number;
      // Java short patterns with two year digits use a moving 100-year window.
      if (part.value.length === 2 && raw.length === 2) {
        const start = new Date().getUTCFullYear() - 80;
        year = start + ((number - (start % 100) + 100) % 100);
      }
    } else return false;
  }
  return text.length === 0 && year > 0 && calendarDate(year, month, day);
}
