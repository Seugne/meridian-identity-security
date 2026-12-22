"""Préparer les sources défensives depuis WSL, sans exécuter le code du labo.

python3 tools/import_sources.py
python3 tools/import_sources.py --integrer DOSSIER_RELU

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
    "governance/verifier_tp5.py": "tp5/verifier_tp5.py",
    "wazuh/local_rules.xml": "tp6/rules/local_rules.xml",
    "wazuh/local_decoder.xml": "tp6/decoders/local_decoder.xml",
}
PATTERN = re.compile(
    r"(?i)BEGIN [\w ]*PRIVATE KEY|(?:password|passwd|secret|token|api_key|pwd)"
    r"""["']?\s*[:=]\s*["']?[\w./+-]{4,}|://[^/\s]+:[^/\s]+@|gh[pousr]_|"""
    r"AKIA[A-Z0-9]{16}|/home/[\w.-]+/|[\w.+-]+@[\w.-]+\.[a-z]{2,}"
)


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
    args = parser.parse_args()
    home = Path.home().resolve()
    repo = Path(__file__).resolve().parents[1]
    if args.integrer:
        root = args.integrer.resolve()
        if root.parent != home or not root.name.startswith("meridian-review-"):
            raise SystemExit("Utiliser le dossier de revue créé au premier passage.")
        files = {name: read_file(root, name) for name in FILES}
    else:
        lab = home / "labs/meridian-iam"
        files = {name: read_file(lab, src) for name, src in FILES.items()}
        root = Path(tempfile.mkdtemp(prefix="meridian-review-", dir=home))
        write_files(root, files)
        print(f"Dossier de revue — {root}")

    flagged = False
    for name, data in files.items():
        if name.endswith(".xml"):
            problem = xml_issue(data)
            if problem:
                print(f"XML à vérifier — {name} — {problem}")
                flagged = True
        lines = [str(n) for n, line in enumerate(data.splitlines(), 1)
                 if PATTERN.search(line)]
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
