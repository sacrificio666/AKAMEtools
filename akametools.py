import socket
import requests
import time
import json

banner = """  ▀▓▓▀▀▀▀▀▓▓▄ ▀▓▓▀    ▀▓█▀   ▀▓▓▀▀▀▀▀▓▓▄ ▀▓▓▀▀▀▓▓▄▀▀▀▓▓▄    ▀▓▓▀▀▀▀▀▓▒▄ 
   ▒▓      ▒▓  ▒▓      ▒▒▌    ▒▓      ▒▓  ▒▓    ▒▓    ▒▓     ▒░      ▀▀ 
   ▒▀  ▄▄▄█▒▀  ▒▒  ▄▄▄░░▀     ▒▀  ▄▄▄█▒▀  ▒▒    ▓▒    ▓▒     ░▀  ▄▄     
  ▄▄▀▀▀    ▄▒  ▒░▀▀  ▄▄▄     ▄▄▀▀▀    ▄▒  ▒░   ▄▒▒▄   ▒▒    ▄▄▀▀▀  ▄▄▄  
▄▀ ▄░      ░░  ░░     ▀░░  ▄▀ ▄░      ░░  ░░          ░░  ▄▀ ▄░     ▀█░ 
 ▀ ░░      ░█  ░░      ░█   ▀ ░░      ░█  ░░          ░█   ▀ ██      ██▌
  ▄██      ██ ▄██▄    ▄██▄   ▄██      ██ ▄██         ▄██▄   ▄██▄▄▄▄▄██▀ """

for linha in banner.splitlines():
    print(linha)
    time.sleep(0.15)
print("                                 [TOOLS BY SACRIFICIO]")


print("[1]DoS")
print("[2]DNS view")
print("[3]IP lookup")
print("[4]DNS lookup")
print("[5]Vunerability scanner")


slc = input("┌──(akame㉿localhost)-[~]\n└─# ")

if slc == "1":
    target = input("URL> ")
    while True:
        r = requests.get(target)
        print(f"[+] Status: {r.status_code}")


if slc == "2":
    print("use o nome do site nao a url, exemplo google.com!")
    tgr = input("HostName> ")
    ip = socket.gethostbyname(tgr)
    print(f"[+] Target:{tgr}")
    print(f"[+] IP: {ip}")


if slc == "3":
    ip2 = input("IP> ")

    url = f"https://ipwho.is/{ip2}"

    r2 = requests.get(url)
    data = r2.json()

    if data["success"]:
        print(f"[+] IP: {data['ip']}")
        print(f"[+] Country: {data['country']}")
        print(f"[+] City: {data['city']}")
        print(f"[+] Latitude: {data['latitude']}")
        print(f"[+] Longitude: {data['longitude']}")

    else:
        print("[-] ERROR")
    

if slc == "4":
    target = input("Target> ")

    r = socket.getaddrinfo(target, None)

    ips = set()

    for host in r:

        if host[0] == socket.AF_INET:
            ips.add(host[4][0])

        elif host[0] == socket.AF_INET6:
            ips.add(host[4][0])

    print("\n[+] IPs:")

    if ips:
        for ip in ips:
            print(ip)
    else:
        print("[-] Nenhum IP encontrado")
    
    
def registrar(status, vulnerabilidade):
    resul[status].append(vulnerabilidade)


def registrar(status, vulnerabilidade):
    resul[status].append(vulnerabilidade)


def registrar(resultados, status, vulnerabilidade):
    resultados[status].append(vulnerabilidade)


if slc == "5":
    alvo = input("Target> ").strip()

    if not alvo.startswith(("http://", "https://")):
        alvo = "https://" + alvo

    resul = {
        "confirmados": [],
        "pode ter": [],
        "nao encontrado": [],
        "informativos": []
    }

    print("\n[*] Iniciando analise...")

    try:
        r = requests.get(
            alvo,
            timeout=10,
            allow_redirects=True
        )

        print(f"\n[+] Status HTTP: {r.status_code}")
        print(f"[+] URL final: {r.url}")

        # SECURITY HEADERS
        print("\n[*] Security Headers...")

        headers_seguranca = [
            "Content-Security-Policy",
            "Strict-Transport-Security",
            "X-Frame-Options",
            "X-Content-Type-Options",
            "Referrer-Policy",
            "Permissions-Policy"
        ]

        for header in headers_seguranca:
            if header in r.headers:
                registrar(
                    resul,
                    "nao encontrado",
                    f"{header}: presente"
                )
            else:
                registrar(
                    resul,
                    "pode ter",
                    f"Header ausente: {header}"
                )

        # INFORMATION DISCLOSURE
        print("\n[*] Information Disclosure...")

        headers_info = [
            "Server",
            "X-Powered-By",
            "X-AspNet-Version",
            "X-Runtime"
        ]

        for header in headers_info:
            valor = r.headers.get(header)

            if valor:
                registrar(
                    resul,
                    "informativos",
                    f"{header}: {valor}"
                )

        # DIRECTORY LISTING
        print("\n[*] Directory Listing...")

        html = r.text.lower()

        indicadores = [
            "<title>index of",
            "directory listing for",
            "parent directory"
        ]

        if any(item in html for item in indicadores):
            registrar(
                resul,
                "pode ter",
                "Possivel Directory Listing"
            )
        else:
            registrar(
                resul,
                "nao encontrado",
                "Nenhum indicador de Directory Listing"
            )

        # HTTPS
        print("\n[*] HTTPS...")

        if r.url.startswith("https://"):
            registrar(
                resul,
                "informativos",
                "Conexao HTTPS estabelecida"
            )
        else:
            registrar(
                resul,
                "pode ter",
                "O destino utiliza HTTP sem criptografia"
            )

        # XSS PASSIVE CHECK
        print("\n[*] XSS...")

        if "Content-Security-Policy" not in r.headers:
            registrar(
                resul,
                "pode ter",
                "Ausencia de CSP: revisar protecao contra XSS"
            )
        else:
            registrar(
                resul,
                "informativos",
                "CSP presente: verificar suas diretivas"
            )

        # SQL ERROR DISCLOSURE
        print("\n[*] SQL Error Disclosure...")

        erros_sql = [
            "sql syntax",
            "mysql_fetch",
            "sqlite_error",
            "postgresql",
            "ora-"
        ]

        if any(erro in html for erro in erros_sql):
            registrar(
                resul,
                "pode ter",
                "Possivel mensagem de erro SQL exposta"
            )
        else:
            registrar(
                resul,
                "nao encontrado",
                "Nenhum indicador de erro SQL na pagina"
            )

        # PATH DISCLOSURE
        print("\n[*] Path Disclosure...")

        indicadores_path = [
            "traceback (most recent call last)",
            "file not found:",
            "stack trace",
            "fatal error:"
        ]

        if any(item in html for item in indicadores_path):
            registrar(
                resul,
                "pode ter",
                "Possivel exposicao de caminhos ou erros internos"
            )
        else:
            registrar(
                resul,
                "nao encontrado",
                "Nenhum indicador de exposicao de caminhos"
            )

        # RESULTS
        print("\n========== SCAN RESULTS ==========")

        for status, vulnerabilidades in resul.items():

            print(f"\n[{status.upper()}]")

            if vulnerabilidades:
                for vuln in vulnerabilidades:
                    print(f"[+] {vuln}")
            else:
                print("[-] Nenhum resultado")

        print("\n[*] Analise concluida.")

    except requests.exceptions.SSLError:
        print("[-] Erro de certificado SSL")

    except requests.exceptions.Timeout:
        print("[-] Tempo limite excedido")

    except requests.exceptions.ConnectionError:
        print("[-] Nao foi possivel conectar ao destino")

    except requests.exceptions.RequestException as erro:
        print(f"[-] Erro na requisicao: {erro}")

    
