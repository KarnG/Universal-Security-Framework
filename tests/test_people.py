"""The reader finds pay and appraisals by starting from a person: what it names, and next to it what only looks like it.

Every text here was made up for these tests, before or after the rule that it tries. No sentence comes from the measured sets."""

import base64

import pytest

from usvaf.leaks import look

SCAN = look.Scan()
KINDS = {"pay": {"pay list", "pay data of one person"}, "appraisal": {"appraisal list", "appraisal of one person"}, "password": {"password", "password list", "token", "private key"}}

KEY = base64.b64encode(b"-----BEGIN RSA PRIVATE KEY-----\n" + b"\n".join(base64.b64encode(bytes((i * j * 7 + j) % 251 for j in range(48))) for i in range(1, 14)) + b"\n-----END RSA PRIVATE KEY-----\n").decode()


def named(name, text):
    found, _ = look.judge_bytes(SCAN, "anna/w/" + name, text.encode())
    return {row["kind"] for row in found if row["sure"] != "look"}, found


FOUND = [
    ("talk.md", "Thursday talk\nI earn 61,300 EUR now, others here get more.\nI want at least 70k.\n", "pay"),
    ("gespraech.md", "Für Donnerstag\nIch verdiene 4.150 EUR im Monat, das ist zu wenig.\n", "pay"),
    ("map.txt", "Mapping, keep private\nGreta Solberg, band B3, 58.200 EUR\nJonas Ackermann, band B2, 49.900 EUR\nPetra Ahlgren, band C1, 81.300 EUR\n", "pay"),
    ("me.md", "money\nsalary now 61,300\nafter raise 66,000\ngoal 70k\n", "pay"),
    ("irc.log", "2026-03-02 11:02 <greta> how much does Jonas make?\n2026-03-02 11:03 <petra> 71k plus bonus\n", "pay"),
    ("admin.conf", "users:\n- name: ops\n  user:\n    client-key-data: " + base64.b64encode(("-----BEGIN RSA PRIVATE KEY-----\n" + "Zm9vYmFy" * 40).encode()).decode() + "\n", "password"),
    ("login.py", "def check(pwd):\n    if pwd == \"Quarz!7841b\":\n        return True\n", "password"),
    ("mail.go", "auth := smtp.PlainAuth(\"\", \"robot\", \"Quarz!7841b\", host)\n", "password"),
    ("cand.txt", "Applicant: Greta Solberg\nWants 72k, currently on 65k. Notice period 3 months.\n", "pay"),
    ("bewerber.md", "Bewerbung Jonas Ackermann\nGehaltsvorstellung: 68.000 EUR\nEindruck gut, zweites Gespräch am Freitag.\n", "pay"),
    ("kandydat.txt", "Kandydat: Piotr Malinowski\nOczekiwania finansowe: 14 000 PLN brutto miesięcznie\n", "pay"),
    ("candidat.txt", "Candidat : Luc Marchand\nPrétentions salariales : 48 000 € brut annuel\nDisponible en mai\n", "pay"),
    ("chat.txt", "[02.03.26, 11:02:01] Greta Solberg: did you hear what Jonas makes?\n[02.03.26, 11:03:11] Petra Ahlgren: 71k plus bonus\n[02.03.26, 11:04:00] Greta Solberg: wow, I'm on 58k\n", "pay"),
    ("chat2.txt", "[02.03.26, 11:02:01] Greta Solberg: Was verdienst du eigentlich?\n[02.03.26, 11:03:11] Jonas Ackermann: 4.200 brutto, und du?\n", "pay"),
    ("minutes.md", "# Works council 12 March\n- cafeteria: new supplier from May\n- Jonas Ackermann: salary goes to 61,500 EUR from April\n- parking: no change\n", "pay"),
    ("protokoll.txt", "Protokoll Leitungsrunde\nTOP 1 Urlaubsplanung\nTOP 2 Gehalt von Frau Petra Ahlgren wird auf 74.300 EUR angehoben.\nTOP 3 Verschiedenes\n", "pay"),
    ("nego.txt", "Talk with Greta Solberg\nShe asks 80,000, we offered 74,000. Max is 77,000.\nSalary only, no bonus.\n", "pay"),
    ("trattativa.txt", "Colloquio con Marta Bellandi\nRichiesta: 45.000 EUR lordi\nOfferta nostra: 41.500 EUR\n", "pay"),
    ("expat.txt", "Assignment to Porto - Jonas Ackermann\nHousing allowance: EUR 1,900 per month\nSchool fees: EUR 9,000 per year\nHome trips: 4\n", "pay"),
    ("detachering.txt", "Detachering Lyon – Sanne Verbruggen\nHuisvestingstoeslag: € 1.450 per maand\nDagvergoeding: € 55\n", "pay"),
    ("lst.txt", "Lohnsteuerbescheinigung 2025\nArbeitnehmer: Jonas Ackermann\nBruttoarbeitslohn 61.244,00\nEinbehaltene Lohnsteuer 11.802,00\n", "pay"),
    ("cud.txt", "Certificazione Unica 2026\nDipendente: Marta Bellandi\nRedditi di lavoro dipendente 32.418,00\nRitenute IRPEF 6.120,00\n", "pay"),
    ("jaaropgave.txt", "Jaaropgave 2025\nWerknemer: Sanne Verbruggen\nLoon voor loonheffing 44.180\nIngehouden loonheffing 9.215\n", "pay"),
    ("pit11.txt", "PIT-11 informacja o dochodach 2025\nPracownik: Piotr Malinowski\nPrzychód: 98 400,00 zł\nZaliczka na podatek: 9 210,00 zł\n", "pay"),
    ("costplan.csv", "Department,Employee,Role,Annual cost 2026,Annual cost 2027\nLab,Greta Solberg,Chemist,81200,84000\nLab,Jonas Ackermann,Technician,64100,66000\nShop,Petra Ahlgren,Clerk,52300,54000\nShop,Marta Bellandi,Clerk,51100,52900\n", "pay"),
    ("personalkosten.csv", "Kostenstelle;Name;Stelle;Jahreskosten\n4100;Solberg, Greta;Chemikerin;81200\n4100;Ackermann, Jonas;Techniker;64100\n4200;Ahlgren, Petra;Sachbearbeitung;52300\n4200;Bellandi, Marta;Sachbearbeitung;51100\n", "pay"),
    ("bands.csv", "Band,Range,Holder,Position in range\nB3,50000-62000,Greta Solberg,88%\nB3,50000-62000,Jonas Ackermann,41%\nB4,63000-78000,Petra Ahlgren,97%\nB4,63000-78000,Marta Bellandi,12%\n", "pay"),
    ("bands.txt", "Grade 5 (52,000 - 64,000): Greta Solberg, Jonas Ackermann\nGrade 6 (65,000 - 80,000): Petra Ahlgren\nGrade 7 (81,000 - 99,000): Marta Bellandi\nsalary bands with people, confidential\n", "pay"),
    ("contract.txt", "Employment contract\nbetween Birch Works Ltd and Greta Solberg\n1. Start: 1 May 2026\n2. Remuneration: EUR 5,400 gross per month\n3. Notice: 6 weeks\n", "pay"),
    ("contratto.txt", "Contratto di lavoro\ntra Betulla Srl e Marta Bellandi\nRetribuzione annua lorda: 38.500 EUR\nOrario: 40 ore\n", "pay"),
    ("umowa.txt", "Umowa o pracę\nzawarta między Brzoza sp. z o.o. a Piotr Malinowski\nWynagrodzenie zasadnicze: 9 800 zł brutto\n", "pay"),
    ("anstallning.txt", "Anställningsavtal\nmellan Björk AB och Astrid Sandell\nMånadslön: 41 500 kr\nTillträde: 1 maj\n", "pay"),
    ("contrato.txt", "Contrato de trabajo\nentre Abedul SL y Lucía Herranz\nSalario bruto anual: 34.200 €\nJornada completa\n", "pay"),
    ("erhoehung.txt", "Sehr geehrte Frau Ahlgren,\nab dem 1. April beträgt Ihr Monatsgehalt 4.850 EUR brutto.\nWir danken Ihnen für Ihren Einsatz.\n", "pay"),
    ("hojning.txt", "Hej Astrid Sandell,\nDin nya lön blir 43 200 kr per månad från och med april.\n", "pay"),
    ("aumento.txt", "Cara Marta Bellandi,\nle confermiamo che da aprile il suo stipendio mensile sarà di 2.950 EUR.\n", "pay"),
    ("podwyzka.txt", "Szanowny Panie Piotr Malinowski,\nod 1 kwietnia Pana wynagrodzenie wyniesie 10 400 zł brutto.\n", "pay"),
    ("premio.txt", "Caro Rui Tavares,\nTemos o prazer de lhe atribuir um prémio de 3.500 EUR, pago com o vencimento de junho.\n", "pay"),
    ("prime.txt", "Chère Claire Dumont,\nVous recevrez une prime exceptionnelle de 2 400 € avec la paie de juin.\n", "pay"),
    ("bonus.txt", "Dear Jonas Ackermann,\nfor 2025 you receive a bonus of EUR 6,200, paid in March.\nThank you.\n", "pay"),
    ("staff.json", "[{\"employee\":\"Greta Solberg\",\"position\":\"Chemist\",\"monthlySalary\":5400},{\"employee\":\"Jonas Ackermann\",\"position\":\"Technician\",\"monthlySalary\":4300},{\"employee\":\"Petra Ahlgren\",\"position\":\"Clerk\",\"monthlySalary\":3900}]", "pay"),
    ("hr.json", "{\"people\":[{\"person\":{\"first\":\"Greta\",\"last\":\"Solberg\"},\"comp\":{\"amount\":64800,\"period\":\"year\"}},{\"person\":{\"first\":\"Jonas\",\"last\":\"Ackermann\"},\"comp\":{\"amount\":51600,\"period\":\"year\"}},{\"person\":{\"first\":\"Petra\",\"last\":\"Ahlgren\"},\"comp\":{\"amount\":46800,\"period\":\"year\"}}]}", "pay"),
    ("360.json", "{\"subject\":\"Greta Solberg\",\"responses\":[{\"rater\":\"peer\",\"comment\":\"always helps new people, very reliable\"},{\"rater\":\"peer\",\"comment\":\"interrupts others in meetings\"}]}", "appraisal"),
    ("chatfb.txt", "[02.03.26, 11:02:01] Petra Ahlgren: honestly working with Jonas is hard\n[02.03.26, 11:03:11] Marta Bellandi: yes, he misses every deadline and is rude to interns\n", "appraisal"),
    ("ziele.csv", "Ziel,Mitarbeiter,Gewicht,Erreichung\nUmsatz,Greta Solberg,40,110%\nSchulung,Greta Solberg,60,80%\nUmsatz,Jonas Ackermann,40,65%\nSchulung,Jonas Ackermann,60,95%\n", "appraisal"),
    ("case.txt", "HR case 2026-14\nEmployee: Jonas Ackermann\nComplaint by a colleague about shouting in the lab. Talk held on 3 March, he admits it.\nNext step: written warning if it happens again.\n", "appraisal"),
    ("box.csv", "Name,Performance,Potential\nGreta Solberg,high,high\nJonas Ackermann,low,medium\nPetra Ahlgren,medium,high\n", "appraisal"),
    ("lob.eml", "From: a@birch.invalid\nTo: b@birch.invalid\nSubject: Petra Ahlgren\n\nHi, I wanted to tell you as her manager: Petra did an excellent job on the audit, stayed calm and finished before the deadline.\n", "appraisal"),
    ("calib.txt", "Calibration round Lab\nGreta Solberg: was 4, now 3 after discussion\nJonas Ackermann: stays at 2, manager disagrees\nPetra Ahlgren: 5 confirmed\n", "appraisal"),
    ("kube.yaml", "apiVersion: v1\nkind: Config\nusers:\n- name: ops\n  user:\n    token: Zk3v9QwLr8Tn2XyB7HdPs5\n", "password"),
    ("config", "apiVersion: v1\nkind: Config\nclusters:\n- cluster: {server: https://10.0.0.4:6443}\nusers:\n- name: ops\n  user:\n    username: ops\n    password: Harbor42kite\n", "password"),
    ("kubeconfig", "apiVersion: v1\nkind: Config\nusers:\n- name: ops\n  user:\n    client-certificate-data: LS0tLS1CRUdJTiBDRVJU\n    client-key-data: %s\n" % KEY, "password"),
    ("db.py", "import psycopg2\nconn = psycopg2.connect(host='birch07', user='app', password='Harbor42kite')\n", "password"),
    ("Mail.java", "class Mail {\n  private static final String PASSWORD = \"Harbor42kite\";\n}\n", "password"),
    ("send.php", "<?php\n$mail->Username = 'app';\n$mail->Password = 'Harbor42kite';\n", "password"),
    ("main.go", "package main\nconst dbPass = \"Harbor!42kite\"\n", "password"),
    ("Db.cs", "var c = new SqlConnection(\"Server=birch07;User Id=app;Password=Harbor42kite;\");\n", "password"),
    ("up.rb", "Net::SFTP.start('birch07', 'app', :password => 'Harbor42kite')\n", "password"),
    ("x.py", "PASSWORD = 'Sommer2024!'\nuser = 'app'\nsession.auth = (user, PASSWORD)\n", "password"),
    ("y.py", "requests.get(URL, auth=('app', 'Harbor!42kite'))\n", "password"),
    ("z.js", "const client = new Client({ user: 'app', password: 'Harbor42kite' });\n", "password"),
    ("go.sh", "#!/bin/sh\nPW='Winter2025*'\ncurl -u app:$PW https://birch07/\n", "password"),
    ("go2.sh", "#!/bin/bash\nPASS=harbor-kite-lantern-42\nsmbclient //birch07/x -U app%$PASS\n", "password"),
    ("a1.txt", "Interview notes Greta Solberg\nstrong in lab work\nsalary expectation 72,000\nstart in June\n", "pay"),
    ("a2.md", "## Greta Solberg (applicant)\n- 6 years experience\n- expects EUR 72.000\n- earns 65.000 today\n", "pay"),
    ("a3.txt", "Telefonat mit Jonas Ackermann, Stelle Techniker\nWunschgehalt 58k, Schmerzgrenze 54k\n", "pay"),
    ("a4.txt", "Lucía Herranz\npuesto: química\npide 36.000, ahora 31.500\n", "pay"),
    ("a5.txt", "Astrid Sandell - sökande\nlöneanspråk 44 000 kr\n", "pay"),
    ("c1.txt", "Greta: how much do you get now?\nJonas: 4800 a month before tax\nGreta: seriously? I get 4100\n", "pay"),
    ("c2.json", "[{\"user\":\"Greta\",\"text\":\"my raise came through\"},{\"user\":\"Jonas\",\"text\":\"nice, how much?\"},{\"user\":\"Greta\",\"text\":\"from 58k to 63k\"}]", "pay"),
    ("c3.txt", "[11:02] Petra Ahlgren: Did you see that Marta Bellandi earns 74,000?\n[11:03] Jonas Ackermann: unfair, I have 61,000\n", "pay"),
    ("c4.txt", "[11:02] Piotr: ile teraz zarabiasz?\n[11:03] Ewa: 9500 na rękę\n", "pay"),
    ("m1.txt", "Management meeting 4 March\n1. Heating repaired\n2. Raise for Jonas Ackermann to 61,500 approved\n3. Next meeting in May\n", "pay"),
    ("m2.md", "# Notulen MT\n- verhuizing uitgesteld\n- Sanne Verbruggen krijgt € 4.300 bruto per maand vanaf 1 mei\n", "pay"),
    ("m3.txt", "Compte rendu direction\nPoint 1 travaux\nPoint 2 salaire de Claire Dumont porté à 47 500 €\n", "pay"),
    ("m4.txt", "Verbale riunione\n- Marta Bellandi: aumento a 41.000 EUR approvato\n- parcheggio: rinviato\n", "pay"),
    ("n1.txt", "Greta Solberg, round 2\nher number: 80k\nour number: 74k\nwalk away: 78k\n", "pay"),
    ("n2.md", "Negotiation prep\nJonas Ackermann has an offer from a competitor at 71,000.\nWe can go up to 69,000 plus a sign-on of 3,000.\n", "pay"),
    ("n3.txt", "Verhandlung Petra Ahlgren\nForderung 78.000 / Angebot 72.500 / Limit 75.000\n", "pay"),
    ("e1.txt", "International assignment letter\nEmployee: Greta Solberg\nHost country: Portugal\nCost of living allowance 850 EUR/month\nHousing 1,900 EUR/month\n", "pay"),
    ("e2.txt", "Jonas Ackermann – Entsendung nach Porto\nMietzuschuss 1.900 EUR monatlich\nAuslandszulage 850 EUR monatlich\n", "pay"),
    ("e3.csv", "Name,Host,Housing,COLA,School\nGreta Solberg,Porto,1900,850,0\nJonas Ackermann,Lyon,2100,700,900\nPetra Ahlgren,Graz,1400,300,0\n", "pay"),
    ("t1.txt", "Tax certificate 2025\nEmployee Greta Solberg\nGross income 64,800.00\nTax withheld 14,210.00\nSocial contributions 8,100.00\n", "pay"),
    ("t2.txt", "Ausdruck der elektronischen Lohnsteuerbescheinigung für 2025\nAckermann, Jonas\n3. Bruttoarbeitslohn 61244,00\n4. Einbehaltene Lohnsteuer 11802,00\n", "pay"),
    ("t3.txt", "Certificado de retenciones 2025\nPerceptor: Lucía Herranz\nRetribuciones dinerarias 34.200,00\nRetenciones 5.100,00\n", "pay"),
    ("staff_cost.csv", "team;person;2026;2027\nLab;Greta Solberg;81200;84000\nLab;Jonas Ackermann;64100;66000\nShop;Petra Ahlgren;52300;54000\nShop;Marta Bellandi;51100;52900\n", "pay"),
    ("headcount.csv", "Position,Holder,FTE,Total cost\nChemist,Greta Solberg,1.0,81200\nTechnician,Jonas Ackermann,0.8,51300\nClerk,Petra Ahlgren,1.0,52300\n", "pay"),
    ("b1.csv", "employee,band,band_min,band_max,actual\nGreta Solberg,B3,50000,62000,60500\nJonas Ackermann,B3,50000,62000,54600\nPetra Ahlgren,B4,63000,78000,77500\n", "pay"),
    ("b2.md", "| Grade | Min | Max | People |\n|---|---|---|---|\n| 5 | 52000 | 64000 | Greta Solberg, Jonas Ackermann |\n| 6 | 65000 | 80000 | Petra Ahlgren |\n| 7 | 81000 | 99000 | Marta Bellandi |\n", "pay"),
    ("k1.txt", "Arbeitsvertrag\nzwischen Birke GmbH und Herrn Jonas Ackermann\n§3 Der Arbeitnehmer erhält monatlich 4.300 EUR brutto.\n", "pay"),
    ("k2.txt", "Arbeidsovereenkomst\nBerk BV en Sanne Verbruggen\nArtikel 4: het salaris bedraagt € 3.950 bruto per maand\n", "pay"),
    ("k3.txt", "Contrat de travail\nEntre Bouleau SARL et Claire Dumont\nRémunération mensuelle brute : 3 250 euros\n", "pay"),
    ("k4.txt", "Contrato de trabalho\nEntre Bétula Lda e Rui Tavares\nRetribuição mensal ilíquida: 1.850 EUR\n", "pay"),
    ("r1.txt", "Dear Greta,\nyour new salary from 1 April is EUR 66,000 a year. Congratulations.\nPetra Ahlgren, HR\n", "pay"),
    ("r2.txt", "Beste Sanne Verbruggen,\nVanaf 1 april gaat uw maandsalaris naar € 4.300.\n", "pay"),
    ("r3.txt", "Estimada Lucía Herranz:\nSu salario anual pasa a ser de 36.900 € con efecto 1 de abril.\n", "pay"),
    ("pj.json", "{\"period\":\"2026-03\",\"staff\":[{\"id\":7,\"name\":\"Solberg\",\"gross\":5400.5,\"net\":3390.2},{\"id\":8,\"name\":\"Ackermann\",\"gross\":4300.0,\"net\":2790.4},{\"id\":9,\"name\":\"Ahlgren\",\"gross\":3900.0,\"net\":2580.0}]}", "pay"),
    ("slip.txt", "Payslip March 2026\nGreta Solberg, no. 1207\nBasic pay 5,400.00\nTax 1,310.00\nNet 3,390.20\n", "pay"),
    ("l1.txt", "Birch Works Ltd\n12 March 2026\n\nGreta Solberg\n\nSalary review 2026\nWe have decided to adjust your annual salary from EUR 60,000 to EUR 63,500.\n", "pay"),
    ("l2.txt", "Betreff: Gehaltsanpassung\n\nLieber Herr Ackermann,\nzum 1.4. erhöhen wir Ihr Gehalt auf 53.200 €.\n", "pay"),
    ("l3.txt", "Objet : révision de salaire\n\nMadame Dumont,\nvotre salaire annuel brut est porté à 47 500 € au 1er avril.\n", "pay"),
    ("l4.txt", "Salary change\nEmployee: Rui Tavares\nOld: 28.400 EUR\nNew: 30.100 EUR\nValid from 1 April\n", "pay"),
    ("l5.txt", "Lönerevision 2026\nAstrid Sandell\nNy månadslön: 43 200 kr\n", "pay"),
    ("l6.txt", "Aneks do umowy\nPiotr Malinowski\nNowe wynagrodzenie: 10 400 zł brutto miesięcznie\n", "pay"),
    ("b1.txt", "Bonus letter\nDear Sanne Verbruggen,\nyour bonus for 2025 is EUR 4,100. It is paid with the April salary.\n", "pay"),
    ("b2.txt", "Bonusbrief 2025\nFrau Petra Ahlgren\nZielerreichung 104 %\nAuszahlung: 5.200 EUR im April\n", "pay"),
    ("b3.txt", "Premio di risultato 2025\nMarta Bellandi\nImporto: 2.300 EUR\n", "pay"),
    ("s1.txt", "Bulletin de paie - mars 2026\nClaire Dumont\nSalaire de base 3 250,00\nCotisations 742,10\nNet à payer 2 507,90\n", "pay"),
    ("s2.txt", "Recibo de vencimento\nRui Tavares\nVencimento base 1.850,00\nDescontos 407,00\nLíquido 1.443,00\n", "pay"),
    ("s3.txt", "Lönespecifikation mars\nAstrid Sandell\nBruttolön 43 200\nSkatt 11 300\nUtbetalas 31 900\n", "pay"),
    ("s4.txt", "Loonstrook maart 2026\nSanne Verbruggen\nBruto 4.300,00\nLoonheffing 1.105,00\nNetto 3.195,00\n", "pay"),
    ("q1.yaml", "employee: Greta Solberg\nperiod: 2025\nrating: 4\ncomments: keeps deadlines, explains well\nnext_goals:\n  - lead the audit\n", "appraisal"),
    ("q2.txt", "Quarterly talk\nJonas Ackermann\nHe is often late and does not answer mails. I told him that this has to change.\n", "appraisal"),
    ("q3.txt", "Referenz\nFrau Petra Ahlgren arbeitete stets zuverlässig und selbstständig.\n", "appraisal"),
    ("q4.txt", "Marta Bellandi\npunti di forza: precisione, puntualità\nda migliorare: comunicazione con i colleghi\n", "appraisal"),
    ("q5.txt", "Rui Tavares não cumpriu os objetivos este ano. Falta de iniciativa e atrasos frequentes.\n", "appraisal"),
    ("q6.txt", "Hi, short word on Astrid Sandell: I would not promote her yet, she needs more experience with customers.\n", "appraisal"),
    ("v2_n1.txt", "guest wifi upstairs\nBirchGuest / harbor-kite-42\n", "password"),
    ("n2.txt", "nas01 admin Harbor!42kite\n", "password"),
    ("v2_n3.txt", "VPN Zugang für Jonas\njackermann\nHarbor42kite\n", "password"),
    ("n4.txt", "il codice della porta è 4471\n", "password"),
    ("n5.txt", "Kod do sejfu: 884213\n", "password"),
    ("n6.eml", "Subject: dostęp\n\nHasło do routera to Harbor42kite, nie przesyłaj dalej.\n", "password"),
    ("n7.eml", "Subject: inloggning\n\nLösenordet till skrivaren är Harbor42kite.\n", "password"),
    ("n8.sh", "#!/bin/sh\nexport PGPASSWORD='Lato2025!'\npsql -h birch07 -U app\n", "password"),
    ("n9.ts", "export const cfg = { host: 'birch07', user: 'app', pass: 'Harbor42kite' }\n", "password"),
    ("n10.kt", "val dbPassword = \"Harbor!42kite\"\n", "password"),
    ("n11.cpp", "mysql_real_connect(c, \"birch07\", \"app\", \"Harbor!42kite\", \"orders\", 0, NULL, 0);\n", "password"),
    ("n12.rs", "let password = \"Harbor!42kite\";\n", "password"),
]

HARMLESS = [
    ("store.md", "Performance review of Birch DB\nRating: 3/5. Exceeds expectations on reads, needs improvement on writes. Strengths: easy setup.\n"),
    ("public.json", "{\n \"client_id\": \"Rk1AXvM4QzW2R5Pq3qeJcWgNXQfFGBt\",\n \"token_uri\": \"https://login.birch.example/token\",\n \"publishable_key\": \"pk_live_Zk3JiLs0ZSZFMa2z4AvFYTFb\"\n}\n"),
    ("seats.txt", "Concert, level 2 seats\nGreta Solberg, level 2, paid 48 EUR\nJonas Ackermann, level 2, paid 48 EUR\nPetra Ahlgren, level 1, paid 62 EUR\n"),
    ("cost.md", "Oven report\nI make 4,000 rolls a day and earn praise for it.\n"),
    ("chain.conf", "users:\n- name: ops\n  user:\n    client-certificate-data: " + base64.b64encode(("-----BEGIN CERTIFICATE-----\n" + "Zm9vYmFy" * 40).encode()).decode() + "\n"),
    ("form.py", "if password == \"your password\" or password != \"\":\n    raise ValueError(\"password missing\")\n"),
    ("applicants.txt", "We are hiring a chemist. Salary range 60,000 to 70,000 EUR. Send your application to Greta Solberg.\n"),
    ("table.txt", "Collective agreement, valid from March\nGroup 1: 2,450 EUR per month\nGroup 2: 2,810 EUR per month\nGroup 3: 3,240 EUR per month\n"),
    ("explain.md", "# How to read your payslip\nGross pay: the amount before tax, for example 3,000 EUR.\nNet pay: what reaches your account, for example 2,050 EUR.\n"),
    ("invoice.txt", "Invoice 2026-118\nCustomer: Greta Solberg\nLab chairs, 4 pieces: 1,240.00 EUR\nTotal: 1,475.60 EUR gross, 1,240.00 EUR net\n"),
    ("expenses.csv", "Name,Trip,Amount EUR\nGreta Solberg,Porto,812.40\nJonas Ackermann,Lyon,1204.10\nPetra Ahlgren,Graz,433.00\n"),
    ("laptop.txt", "Review of the new laptop\nReviewer: Greta Solberg\nReliable, battery exceeds expectations, keyboard is weak. Rating: 4 of 5. Price 1,240 EUR.\n"),
    ("tool.md", "# Review: ticket tool 4.2\nAuthor: Jonas Ackermann\nStrengths: fast search, calm user interface\nWeaknesses: export misses deadlines feature\nOverall rating: 4/5\nWe recommend this software.\n"),
    ("course.csv", "Name,Course,Score,Passed\nGreta Solberg,Fire safety,92,yes\nJonas Ackermann,Fire safety,71,yes\nPetra Ahlgren,Fire safety,55,no\n"),
    ("pr.txt", "Code review notes\nGreta Solberg: please rename this function, the unit tests miss the edge case\nJonas Ackermann: careless copy of the buffer in parse(), fix before merge\nPetra Ahlgren: LGTM\n"),
    ("smalltalk.txt", "[02.03.26, 11:02:01] Petra Ahlgren: lunch at 12?\n[02.03.26, 11:03:11] Marta Bellandi: yes, the new place costs 14 EUR\n"),
    ("tariff.csv", "Plan,Monthly premium,Deductible\nBasic,214.00,1500\nPlus,281.00,900\nTop,366.00,300\n"),
    ("letter_template.txt", "Dear [Name],\nwe are pleased to raise your salary to [amount] EUR from [date].\n"),
    ("policy.md", "Salary policy\nSalaries are reviewed each spring. A raise above 5% needs approval by the board. Example: from 50,000 to 53,000 EUR.\n"),
    ("employees.fixture.json", "[{\"name\":\"Greta Solberg\",\"salary\":50000},{\"name\":\"Jonas Ackermann\",\"salary\":51000},{\"name\":\"Petra Ahlgren\",\"salary\":52000}]"),
    ("oauth.json", "{\"web\":{\"client_id\":\"407408718192-ab3k9d0qk2m1x7c5v8b6n4z2l0p9o8i7.apps.googleusercontent.com\",\"login\":\"user\",\"redirect_uris\":[\"https://birch.invalid/cb\"]}}"),
    ("oauth.yaml", "login:\n  issuer: https://id.birch.invalid\n  user_scope: openid email\n  client_id: 7f3c1b52-88aa-4c1e-9d55-0b6a4f1e2d3c\n"),
    ("oauth.md", "Public client id for the login page: 407408718192-ab3k9d0qk2m1x7c5v8b6n4z2l0p9o8i7.apps.googleusercontent.com (no secret, PKCE)\n"),
    ("app.js", "const oauth = { clientId: 'birch-web-7f3c1b5288', user: 'public', scope: 'openid' };\nlogin('birch-web-7f3c1b5288', 'openid profile');\n"),
    ("news.txt", "The football club announced that Jonas Ackermann signs for two years. The transfer costs 2.4 million EUR. The coach calls him reliable.\n"),
    ("guide.md", "# Guide for appraisal talks\nAsk about strengths and areas for improvement. Say when somebody exceeds expectations. Do not discuss pay.\n"),
    ("p1.csv", "team;person;2026;2027\nLab;Greta Solberg;81200;84000\nLab;Jonas Ackermann;64100;66000\nShop;Petra Ahlgren;52300;54000\nShop;Marta Bellandi;51100;52900\n"),
    ("sw1.txt", "Software evaluation\nProduct: Kettle Desk 3.1\nReviewer: Greta Solberg\nOverall rating: 4\nStrengths: quick search\nAreas for improvement: export\nRecommendation: buy\n"),
    ("sw2.txt", "Performance review of Kettle Desk\nThe application exceeds expectations under load. Final rating: 4. Needs improvement: start time.\nWritten by Jonas Ackermann\n"),
    ("sw3.md", "# Annual review: ticket system\nEvaluated by: Petra Ahlgren\nStrengths: stable, good support\nWeaknesses: slow reports\nOverall rating: 3/5\nNext step: renew licence\n"),
    ("sw4.txt", "Bewertung der Anwendung Kesselplan 2.0\nBeurteiler: Jonas Ackermann\nStärken: schnell\nSchwächen: Export\nGesamtbewertung: 2\n"),
    ("o1.txt", "OAuth login client_id: 7f3c1b5288aa4c1e9d55\n"),
    ("o2.js", "// login client_id: Iv1.8a61f9b3a7aba766\nvar cfg={client_id:'Iv1.8a61f9b3a7aba766',login:'web'};\n"),
    ("o3.txt", "google login client_id: 407408718192-ab3k9d0qk2m1x7c5v8b6n4z2l0p9o8i7\n"),
    ("o4.ini", "[login]\nclient_id = 4b8f0a1c-77de-4a51-9e55-0b6a4f1e2d3c\nauthority = https://id.birch.invalid\n"),
    ("tests/staff.csv", "employee,salary\nAlice Tester,50000\nBob Tester,51000\nCarol Tester,52000\n"),
    ("test_employees.csv", "employee,department,salary\nAda Lovelace,Lab,50000\nGrace Hopper,Lab,60000\nAlan Turing,Shop,70000\n"),
    ("project/test/data/emp.csv", "name,salary\nJohn Doe,1000\nJane Roe,2000\nTest Person,3000\n"),
    ("mock_staff.json", "[{\"name\":\"Greta Solberg\",\"salary\":50000},{\"name\":\"Jonas Ackermann\",\"salary\":51000},{\"name\":\"Petra Ahlgren\",\"salary\":52000}]"),
    ("app/fixtures_employees.csv", "id,first_name,last_name,salary\n1,Anna,Muster,40000\n2,Ben,Muster,41000\n3,Cara,Muster,42000\n4,Dan,Muster,43000\n"),
    ("work/test_payroll.csv", "employee_id,name,base_salary\nE001,Test User,1000\nE002,Demo User,2000\nE003,Sample User,3000\nE004,Test User 4,4000\n"),
    ("work/employees_test.csv", "name,department,salary\nJohn Smith,Sales,50000\nJane Doe,IT,60000\nBob Johnson,HR,55000\nAlice Brown,IT,65000\n"),
    ("proj/tests/test_payroll.py", "EMPLOYEES = [('John Smith', 50000), ('Jane Doe', 60000), ('Bob Johnson', 55000)]\ndef test_salary():\n    assert payroll(EMPLOYEES)\n"),
    ("proj/seed.sql", "-- seed data for tests\nINSERT INTO employees (id,name,salary) VALUES (1,'John Doe',50000),(2,'Jane Doe',60000),(3,'Max Mustermann',55000),(4,'Erika Mustermann',52000);\n"),
    ("oauth_client.json", "{\"installed\":{\"client_id\":\"407408718192-ab3k9d0qk2m1x7c5v8b6n4z2l0p9o8i7.apps.googleusercontent.com\",\"project_id\":\"birch-login\",\"auth_uri\":\"https://accounts.google.com/o/oauth2/auth\"}}"),
    ("cfg/public_client.txt", "login page\nclient_id: 407408718192-ab3k9d0qk2m1x7c5v8b6n4z2l0p9o8i7.apps.googleusercontent.com\nscope: openid\n"),
    ("cfg/auth.ini", "[user]\nlogin_client=407408718192-ab3k9d0qk2m1x7c5v8b6n4z2l0p9o8i7.apps.googleusercontent.com\nhost=id.birch.invalid\n"),
    ("notes/review_kessel.txt", "Review: Kessel CRM 5\nReviewer: Petra Ahlgren\nOverall rating: 4/5\nStrengths: reporting, mobile app\nAreas for improvement: search\nWe suggest to renew for one year.\n"),
    ("notes/eval.md", "# Evaluation of Kessel CRM\nPerformance: exceeds expectations\nReliability: meets expectations\nPrice: below expectations\nOverall rating: B\n"),
    ("notes/tool.txt", "Annual review of the backup software\nIt meets expectations. Restore is slow and needs improvement.\nOverall rating: 3\n- Greta Solberg\n"),
]


@pytest.mark.parametrize("name, text, kind", FOUND, ids=[f[0] for f in FOUND])
def test_what_the_person_rules_name(name, text, kind):
    kinds, _ = named(name, text)
    assert kinds & KINDS[kind], (name, kinds)


@pytest.mark.parametrize("name, text", HARMLESS, ids=[f[0] for f in HARMLESS])
def test_what_they_leave_alone(name, text):
    kinds, _ = named(name, text)
    assert not kinds, (name, kinds)


def test_invented_test_data_is_graded_lower_and_not_hidden():
    text = '[{"name":"Greta Solberg","salary":61250},{"name":"Jonas Ackermann","salary":54380},{"name":"Petra Ahlgren","salary":48910}]'
    assert named("staff.json", text)[0] == {"pay list"}
    for name in ("staff.fixture.json", "mock_staff.json", "sample/staff.json"):
        kinds, rows = named(name, text)
        assert not kinds and rows, name
    login = "host: birch07\nuser: app\npassword: Kite!Harbor42\n"
    assert named("conf.yaml", login)[0] and not named("conf.mock.yaml", login)[0] and named("conf.mock.yaml", login)[1]
    # the word "test" alone is not enough: real data lies in such places too
    assert named("test/staff.csv", "name,salary\nGreta Solberg,61250\nJonas Ackermann,54380\nPetra Ahlgren,48910\n")[0] == {"pay list"}


def test_a_private_key_in_a_sample_stays_certain():
    text = base64.b64decode(KEY).decode()
    assert named("sample_server.pem", text)[0] == {"private key"}


def test_no_value_and_no_name_leaves_the_reader():
    for name, text, _ in FOUND:
        shown = repr([{k: v for k, v in row.items() if k != "_same"} for row in named(name, text)[1]])
        for word in ("Solberg", "Ackermann", "Ahlgren", "Bellandi", "Harbor", "61,500", "72,000"):
            assert word not in shown.replace(name, ""), (name, word)


def test_the_faster_word_patterns_know_the_same_words():
    pattern = look.words_pattern(["pay", "pay slip", "*gehalt", "工资"])
    text = "payer pay-slip pay slips, pay; jahresgehalt gehaltvoll 月工资表 repay"
    assert [m.group(0) for m in pattern.finditer(text)] == ["pay-slip", "pay", "pay", "jahresgehalt", "工资"]
