#!/usr/bin/env python3
"""Read-only validation of the current Meridian AD after TP5 first run."""
from iga_lifecycle import ad_list_accounts, check_sod, effective_groups, classify, read_hr_csv

a=ad_list_accounts()
errors=[]
def check(label, condition):
    print(('OK ' if condition else 'FAIL ')+label)
    if not condition: errors.append(label)

check('R2 pleclerc presente avec employeeID E009', 'pleclerc' in a and a['pleclerc']['employee_id']=='E009')
check('R2 pleclerc: Engineering comme seul groupe direct', 'pleclerc' in a and set(a['pleclerc']['groups'])=={'Engineering'})
check('R3 cgirard: IT-Admins, sans Engineering', 'cgirard' in a and 'IT-Admins' in a['cgirard']['groups'] and 'Engineering' not in a['cgirard']['groups'])
check('R4 contractor2: desactive et conserve', 'contractor2' in a and not a['contractor2']['enabled'] and not a['contractor2']['groups'])
check('R6 jmoreau: Finance-ReadOnly retire', 'jmoreau' in a and 'Finance-ReadOnly' not in a['jmoreau']['groups'])
check('R7 slaurent: Finance-ReadOnly direct + Domain Admins imbrique', 'slaurent' in a and {'Finance-ReadOnly','Domain Admins'}.issubset(effective_groups(a['slaurent']['groups'])))
violations=check_sod(a)
check('R7 violations SoD restantes: slaurent seulement', {u for u,_,_ in violations}=={'slaurent'})
after=classify(read_hr_csv(),a)
check('R5 inventaire apres 0 joiner, 0 mover, 0 leaver, 5 orphans', tuple(len(after[k]) for k in ('joiners','movers','leavers','orphans'))==(0,0,0,5))
if errors:
    raise SystemExit('ECHEC: '+', '.join(errors))
print('RESULTAT: R2/R3/R4/R5/R6/R7 OK')
