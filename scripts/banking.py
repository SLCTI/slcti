"""Read the BMO statements (chequing, savings, Mastercard) of data/banking/ into private/banking.json, which
src/secure_db.js imports as expenses of SLCTI when the site starts, one statement at a time.

Usage: python scripts/banking.py (needs pdfplumber: pip install pdfplumber)

Every bank line is checked against the running balance, every statement against its closing totals and the opening
balance of the next one, and every card statement against its subtotal and credits: the file is not written on an error.
Both folders stay out of Git: the statements and their transactions are bank data. The statements are named
<account>_<YYYY-MM>.pdf (the month they close), directly in data/banking/ or in a folder of it (e.g. one per year).
"""
import glob, json, os, re, sys
import pdfplumber

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCE = os.path.join(ROOT, 'data', 'banking')
TARGET = os.path.join(ROOT, 'private', 'banking.json')

MONTHS = ['jan', 'fév', 'mar', 'avr', 'mai', 'juin', 'juil', 'aoû', 'sep', 'oct', 'nov', 'déc']
NUM = r'\d{1,3}(?: \d{3})*,\d{2}'


def month(name):
    name = name.lower().rstrip('.')
    for i, m in enumerate(MONTHS):
        if name.startswith(m):
            return i + 1
    raise ValueError(name)


def money(text):
    return round(float(text.replace(' ', '').replace(',', '.')), 2)


def dated(day, mon, end_year, end_month):
    m = month(mon)
    year = end_year - 1 if m > end_month else end_year
    return f"{year:04d}-{m:02d}-{int(day.replace('er', '')):02d}"


def lines(path):
    with pdfplumber.open(path) as pdf:
        for page in pdf.pages:
            for line in page.extract_text_lines(x_tolerance=1):
                yield round(line['x0']), line['text'].strip()


def bank(path):
    rows, errors = [], []
    text = list(lines(path))
    end = next(re.search(r'terminée le (\d+) (\w+) (\d{4})', t) for _, t in text if 'terminée le' in t)
    end_year, end_month = int(end.group(3)), month(end.group(2))
    account = next(re.search(r'# (\d{4} \d{4}-\d{3})', t).group(1) for x, t in text if x == 102 and t.startswith('Compte '))
    balance = opening = None
    totals = None
    current = None
    tx = re.compile(rf'^(1er|\d{{1,2}}) (\S+) (.*?) ({NUM}) ({NUM})$')
    for x, t in text:
        if x == 62 and 'Solde d\'ouverture' in t:
            opening = balance = money(re.search(rf'({NUM})$', t).group(1))
            current = None
        elif x == 62 and 'Totaux à la fermeture' in t:
            totals = [money(v) for v in re.findall(NUM, t)]
            current = None
        elif x == 62 and (m := tx.match(t)):
            day, mon, desc, amount, new = m.groups()
            amount, new = money(amount), money(new)
            delta = round(new - balance, 2)
            if abs(delta) != amount:
                errors.append(f'{path}: {t}: balance moves by {delta}, not {amount}')
            balance = new
            current = {'date': dated(day, mon, end_year, end_month), 'account': account, 'description': desc, 'amount': delta}
            rows.append(current)
        elif x == 102 and current and not t.startswith('Compte '):
            current['description'] += ' ' + t
        elif x == 62:
            current = None
    out = -round(sum(r['amount'] for r in rows if r['amount'] < 0), 2)
    into = round(sum(r['amount'] for r in rows if r['amount'] > 0), 2)
    if totals != [out, into]:
        errors.append(f'{path}: totals {totals} vs parsed {[out, into]}')
    return rows, errors, (account, opening, balance, f'{end_year}-{end_month:02d}')


def card(path):
    rows, errors = [], []
    text = list(lines(path))
    end = next(re.search(r'Date du relevé (\d+) (\S+) (\d{4})', t) for _, t in text if 'Date du relevé' in t)
    end_year, end_month = int(end.group(3)), month(end.group(2))
    number = next(re.search(r'(XXXX XXXX XXXX \d{4})', t).group(1) for _, t in text if 'No de carte' in t)
    credits = next(money(re.search(rf'(-?{NUM})', t).group(1).lstrip('-')) for _, t in text if t.startswith('Paiements et crédits'))
    subtotal = None
    current = None
    tx = re.compile(rf'^(\d{{1,2}}) (\S+) (\d{{1,2}}) (\S+) (.*?) ({NUM})( CR)?$')
    for x, t in text:
        if x == 54 and (m := tx.match(t)):
            day, mon, _, _, desc, amount, cr = m.groups()
            amount = money(amount)
            # From SLCTI's side: a purchase takes money out (-), a payment or credit puts it back on the card (+)
            current = {'date': dated(day, mon, end_year, end_month), 'account': number, 'description': desc, 'amount': amount if cr else -amount}
            rows.append(current)
        elif x == 142 and current:
            current['description'] += ' ' + t
        elif t.startswith('Sous-total pour'):
            subtotal = money(re.search(rf'({NUM})$', t).group(1))
            current = None
        else:
            current = None
    purchases = -round(sum(r['amount'] for r in rows if r['amount'] < 0), 2)
    paid = round(sum(r['amount'] for r in rows if r['amount'] > 0), 2)
    if subtotal is not None and purchases != subtotal:
        errors.append(f'{path}: purchases {purchases} vs subtotal {subtotal}')
    if paid != credits:
        errors.append(f'{path}: credits {paid} vs statement {credits}')
    return rows, errors, None


statements, errors, chains = {}, [], {}
for f in sorted(glob.glob(os.path.join(SOURCE, '**', '*.pdf'), recursive=True), key=os.path.basename):
    name = os.path.basename(f)[:-4]
    rows, problems, chain = (card if name.startswith('mastercard') else bank)(f)
    statements[name] = rows
    errors += problems
    if chain:
        account, opening, closing, period = chain
        previous = chains.get(account)
        if previous and previous[1] != opening:
            errors.append(f'{account}: {period} opens at {opening}, {previous[0]} closed at {previous[1]}')
        chains[account] = (period, closing)
    print(f'{name}: {len(rows)} transactions')

if errors:
    sys.exit('\n'.join(['Not written:'] + errors))

os.makedirs(os.path.dirname(TARGET), exist_ok=True)
with open(TARGET, 'w', encoding='utf-8') as out:
    json.dump(statements, out, ensure_ascii=False, indent=1)
print(f'{sum(map(len, statements.values()))} transactions of {len(statements)} statements written to {TARGET}')
