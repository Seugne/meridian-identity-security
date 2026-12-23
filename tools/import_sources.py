"""Préparer les sources défensives depuis WSL, sans exécuter le code du labo.

python3 tools/import_sources.py
python3 tools/import_sources.py --integrer DOSSIER_RELU [--anonymiser]

Le premier passage crée une copie privée hors du dépôt. Relire les fichiers
et retirer les données sensibles dans cette copie. La détection automatique
reste partielle. Aucun appel réseau, ajout Git ou écrasement du dossier cible.
"""
import argparse
import ast
from pathlib import Path
import re
import tempfile
import xml.etree.ElementTree as ET
from xml.parsers.expat import ErrorString

FILES = {
    "openbao/erp-initial.hcl": "policies/erp-app.initial.hcl",
    "openbao/erp-corrected.hcl": "policies/erp-app.corrected.hcl",
    "openbao/finance.hcl": "policies/finance-app.hcl",
    "governance/iga_lifecycle.py": "tp5/iga_lifecycle.py",
    "governance/verify_lifecycle.py": None,
    "wazuh/local_rules.xml": "tp6/rules/local_rules.xml",
    "wazuh/local_decoder.xml": "tp6/decoders/local_decoder.xml",
}
PATTERN = re.compile(
    r"(?i)BEGIN [\w ]*PRIVATE KEY|(?:password|passwd|secret|token|api_key|pwd)"
    r"""["']?\s*[:=]\s*["']?[\w./+-]{4,}|://[^/\s]+:[^/\s]+@|gh[pousr]_|"""
    r"AKIA[A-Z0-9]{16}|/home/[\w.-]+/|[\w.+-]+@[\w.-]+\.[a-z]{2,}"
)


IGA = "governance/iga_lifecycle.py"
EMAIL = re.compile(r"[\w.+-]+@[\w.-]+\.[a-z]{2,}", re.I)
ALIAS = re.compile(r"identity-[0-9]+@example\.invalid")


def clean_commands(data, *, strict=False):
    """Assainir les arguments du module de démonstration sans le lancer."""
    lines = data.splitlines(keepends=True)
    edits = []
    ldap = joins = 0

    def change(node, value):
        if node.lineno != node.end_lineno:
            raise SystemExit("Argument multiligne à examiner.")
        edits.append((node.lineno - 1, node.col_offset, node.end_col_offset, value))

    for node in ast.walk(ast.parse(data)):
        if not isinstance(node, (ast.List, ast.Tuple)):
            continue
        args = node.elts
        values = [getattr(x, "value", None) if isinstance(x, ast.Constant)
                  else None for x in args]
        if "ldapsearch" in values and "-w" in values:
            pos = values.index("-w")
            if pos + 1 >= len(args) or not isinstance(values[pos + 1], str):
                raise SystemExit("Argument LDAP à examiner.")
            change(args[pos], '"-y"')
            change(args[pos + 1], '"/run/secrets/meridian_ldap"')
            ldap += 1
        if "samba-tool" in values:
            start = values.index("samba-tool")
            if values[start:start + 3] == ["samba-tool", "user", "create"]:
                pos = start + 4
                if values[pos:pos + 1] == ["--random-password"]:
                    continue
                if pos >= len(args) or not isinstance(values[pos], str) or values[pos].startswith("-"):
                    raise SystemExit("Création de compte à examiner.")
                change(args[pos], '"--random-password"')
                joins += 1
    if strict and (ldap, joins) != (2, 1):
        raise SystemExit("Le fichier diffère de la version examinée. Aucun envoi.")
    for row, start, end, value in sorted(edits, reverse=True):
        raw = lines[row].encode()
        lines[row] = (raw[:start] + value.encode() + raw[end:]).decode()
    result = "".join(lines)
    ast.parse(result)
    if edits:
        print(f"Arguments corrigés — LDAP {ldap}, création de compte {joins}.")
    return result


def anonymise(data):
    """Remplacer les adresses du module IGA sans modifier les copies de revue."""
    aliases = {}

    def replace(match):
        address = match.group()
        if not EMAIL.fullmatch(address):
            return address
        if address not in aliases:
            aliases[address] = f"identity-{len(aliases) + 1}@example.invalid"
        return aliases[address]

    result = clean_commands(PATTERN.sub(replace, data))
    try:
        ast.parse(result)
    except SyntaxError:
        raise SystemExit("Vérifier la syntaxe Python après anonymisation.") from None
    print(f"IGA — {len(aliases)} adresse(s) distincte(s) remplacée(s).")
    return result


def needs_review(line, anonymised):
    return any(not (anonymised and ALIAS.fullmatch(m.group()))
               for m in PATTERN.finditer(line))


def read_file(root, name):
    path = root / name
    if path.resolve() != path or not path.is_file():
        raise SystemExit(f"Absent ou lien refusé — {name}")
    if not 0 < path.stat().st_size <= 500_000:
        raise SystemExit(f"Taille inattendue — {name}")
    try:
        data = path.read_text(encoding="utf-8")
        if not data.strip() or "\0" in data:
            raise ValueError
        if name.endswith(".py"):
            ast.parse(data)
    except UnicodeDecodeError as exc:
        raise SystemExit(f"UTF-8 invalide — {name}, octet {exc.start + 1}") from None
    except (ValueError, SyntaxError):
        raise SystemExit(f"Format à vérifier — {name}") from None
    return data


def xml_issue(data):
    """Contrôle syntaxique de fragments XML. Aucune modification du fichier."""
    body = data.removeprefix("\ufeff")
    # Conserver la déclaration avant la racine temporaire et les positions
    # de la première ligne dans le corps, même en présence d'un en-tête.
    match = re.match(r"<\?xml\s.*?\?>", body, re.DOTALL)
    header = ""
    if match:
        header = match.group()
        try:
            ET.fromstring(header + "<root/>")
        except ET.ParseError as exc:
            line, col = exc.position
            return f"en-tête ligne {line}, colonne {col + 1} — {ErrorString(exc.code)}"
        body = re.sub(r"[^\n]", " ", header) + body[match.end():]
    try:
        tree = ET.fromstring("<root>\n" + body + "\n</root>")
    except ET.ParseError as exc:
        line, col = exc.position
        line -= 1
        if line > body.count("\n") + 1:
            return "fin du fichier — vérifier les balises non fermées"
        reason = ErrorString(exc.code)
        pos = sum(len(s) + 1 for s in body.split("\n")[:line - 1]) + col
        if body.rfind("<!--", 0, pos) > body.rfind("-->", 0, pos):
            reason += " (vérifier les doubles tirets dans le commentaire)"
        return f"ligne {line}, colonne {col + 1} — {reason}"
    if not len(tree) or (tree.text or "").strip() or any(
        (child.tail or "").strip() for child in tree
    ):
        return "élément manquant ou texte hors balise"
    return None


def write_files(root, files):
    for name, data in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("x", encoding="utf-8") as output:
            output.write(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--integrer", type=Path, help="copie relue et nettoyée")
    parser.add_argument("--anonymiser", action="store_true",
                        help="remplacer les adresses du module IGA à l'import")
    args = parser.parse_args()
    if args.anonymiser and not args.integrer:
        parser.error("--anonymiser exige --integrer")
    home = Path.home().resolve()
    repo = Path(__file__).resolve().parents[1]
    if args.integrer:
        root = args.integrer.resolve()
        if root.parent != home or not root.name.startswith("meridian-review-"):
            raise SystemExit("Utiliser le dossier de revue créé au premier passage.")
        files = {name: read_file(root, name) for name in FILES}
    else:
        lab = home / "labs/meridian-iam"
        files = {name: (read_file(lab, src) if src else read_file(repo / "sources", name))
                 for name, src in FILES.items()}
        root = Path(tempfile.mkdtemp(prefix="meridian-review-", dir=home))
        write_files(root, files)
        print(f"Dossier de revue — {root}")

    verifier = "governance/verify_lifecycle.py"
    if files[verifier] != read_file(repo / "sources", verifier):
        raise SystemExit("Conserver le vérificateur générique du dépôt.")
    if args.anonymiser:
        files[IGA] = anonymise(files[IGA])
    if args.integrer and clean_commands(files[IGA]) != files[IGA]:
        raise SystemExit("Arguments sensibles détectés. Utiliser --anonymiser.")
    flagged = False
    for name, data in files.items():
        if name.endswith(".xml"):
            problem = xml_issue(data)
            if problem:
                print(f"XML à vérifier — {name} — {problem}")
                flagged = True
        lines = [str(n) for n, line in enumerate(data.splitlines(), 1)
                 if needs_review(line, args.anonymiser and name == IGA)]
        flagged |= bool(lines)
        print(name, "— lignes à vérifier", ", ".join(lines) or "aucune signalée")
    if not args.integrer:
        print("Relire les sept copies, y compris les commentaires. Aucun envoi.")
        return
    if flagged:
        raise SystemExit("Intégration suspendue. Examiner les signalements dans la copie.")
    target = repo / "sources"
    if target.exists() or target.is_symlink():
        raise SystemExit("Le dossier sources existe déjà. Aucun écrasement.")
    with tempfile.TemporaryDirectory(dir=repo) as tmp:
        stage = Path(tmp) / "sources"
        write_files(stage, files)
        stage.rename(target)
    print("Sept fichiers intégrés sous sources/. Aucun envoi.")


if __name__ == "__main__":
    main()
