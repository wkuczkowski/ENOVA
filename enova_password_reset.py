#!/usr/bin/env python3
"""
enova_password_reset.py
=======================
Resetuje hasło operatora w bazie danych enova365.

WYMAGANIA:
    Python 3.8+
    pip install pyodbc

    Oraz JEDNA z poniższych bibliotek kryptograficznych (skrypt sprawdzi sam):
      - cryptography   (najczęściej już zainstalowana)
      - pycryptodome
      - pycryptodomex

    Oraz driver ODBC do SQL Server:
      - Windows: zwykle już jest ("SQL Server" lub "ODBC Driver 17/18 for SQL Server")
      - Linux:   https://learn.microsoft.com/en-us/sql/connect/odbc/linux-mac/installing-the-microsoft-odbc-driver-for-sql-server

JAK DZIAŁA:
    1. Sprawdza, czy masz zainstalowane wszystkie zależności
    2. Łączy się z SQL Server (Windows Auth lub SQL Auth)
    3. Wyświetla listę baz danych — wybierasz bazę enova365
    4. Pobiera GUID bazy (z dbo.SystemInfos) i listę operatorów
    5. Oblicza hash nowego hasła algorytmem MACTripleDES (CBC-MAC z 3DES)
       — identycznie jak robi to enova365 wewnętrznie
    6. Wykonuje UPDATE w tabeli dbo.Operators
    7. Po resecie zrestartuj enovę, żeby zmiana była widoczna

UŻYCIE:
    python enova_password_reset.py

UWAGA:
    - Zrób backup bazy przed resetem hasła
    - Skrypt modyfikuje dane w bazie — używaj świadomie
"""

import sys
import os
import uuid
import struct
import getpass

# ═══════════════════════════════════════════════════════════════════════════════
#  SPRAWDZANIE ZALEŻNOŚCI
# ═══════════════════════════════════════════════════════════════════════════════

def check_python_version():
    """Sprawdza wersję Pythona."""
    if sys.version_info < (3, 8):
        print(f"[BŁĄD] Wymagany Python 3.8+, masz {sys.version}")
        print("       Pobierz nową wersję: https://www.python.org/downloads/")
        return False
    return True


def check_pyodbc():
    """Sprawdza, czy pyodbc jest zainstalowany."""
    try:
        import pyodbc  # noqa: F401
        return True
    except ImportError:
        print("[BŁĄD] Brak modułu 'pyodbc'.")
        print()
        print("  Zainstaluj go jedną z poniższych komend:")
        print()
        if sys.platform == "win32":
            print("    pip install pyodbc")
            print("    py -m pip install pyodbc")
        else:
            print("    pip3 install pyodbc")
            print()
            print("  Na Ubuntu/Debian możesz też potrzebować:")
            print("    sudo apt-get install unixodbc-dev")
        return False


def check_odbc_drivers():
    """Sprawdza dostępne drivery ODBC dla SQL Server."""
    import pyodbc
    all_drivers = pyodbc.drivers()
    sql_drivers = [d for d in all_drivers if "SQL Server" in d or "SQL" in d.upper()]

    if not sql_drivers:
        print("[BŁĄD] Nie znaleziono drivera ODBC dla SQL Server.")
        print()
        if sys.platform == "win32":
            print("  Na Windows zwykle jest zainstalowany 'SQL Server' lub")
            print("  'ODBC Driver 17 for SQL Server'.")
            print()
            print("  Jeśli go nie masz, pobierz stąd:")
            print("  https://learn.microsoft.com/en-us/sql/connect/odbc/download-odbc-driver-for-sql-server")
        else:
            print("  Na Linux zainstaluj driver Microsoft:")
            print("  https://learn.microsoft.com/en-us/sql/connect/odbc/linux-mac/installing-the-microsoft-odbc-driver-for-sql-server")
            print()
            print("  Szybka instalacja na Ubuntu 22.04/24.04:")
            print("    curl https://packages.microsoft.com/keys/microsoft.asc | sudo tee /etc/apt/trusted.gpg.d/microsoft.asc")
            print("    sudo add-apt-repository \"$(curl -s https://packages.microsoft.com/config/ubuntu/$(lsb_release -rs)/prod.list)\"")
            print("    sudo apt-get update")
            print("    sudo apt-get install msodbcsql18")
        print()
        print("  Znalezione drivery ODBC (ogółem):", all_drivers if all_drivers else "(brak)")
        return None

    return sql_drivers


def load_triple_des():
    """
    Próbuje załadować 3DES z dostępnych bibliotek kryptograficznych.
    Zwraca funkcję encrypt_3des_cbc(data, key, iv) -> ciphertext.
    """
    errors = []

    # --- Próba 1: cryptography (najczęściej dostępna) ---
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, modes

        # Nowsze wersje (>=43) przeniosły TripleDES do .hazmat.decrepit
        try:
            from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
        except ImportError:
            from cryptography.hazmat.primitives.ciphers.algorithms import TripleDES

        def encrypt_3des_cbc(data, key, iv):
            cipher = Cipher(TripleDES(key), modes.CBC(iv))
            encryptor = cipher.encryptor()
            return encryptor.update(data) + encryptor.finalize()

        return encrypt_3des_cbc
    except ImportError as e:
        errors.append(("cryptography", str(e)))

    # --- Próba 2: pycryptodome (Crypto) ---
    try:
        from Crypto.Cipher import DES3

        def encrypt_3des_cbc(data, key, iv):
            cipher = DES3.new(key, DES3.MODE_CBC, iv)
            return cipher.encrypt(data)

        return encrypt_3des_cbc
    except ImportError as e:
        errors.append(("pycryptodome (Crypto)", str(e)))

    # --- Próba 3: pycryptodomex (Cryptodome) ---
    try:
        from Cryptodome.Cipher import DES3

        def encrypt_3des_cbc(data, key, iv):
            cipher = DES3.new(key, DES3.MODE_CBC, iv)
            return cipher.encrypt(data)

        return encrypt_3des_cbc
    except ImportError as e:
        errors.append(("pycryptodomex (Cryptodome)", str(e)))

    # --- Żadna biblioteka nie jest dostępna ---
    print("[BŁĄD] Brak biblioteki kryptograficznej z obsługą 3DES.")
    print()
    print("  Zainstaluj JEDNĄ z poniższych:")
    print()
    pip_cmd = "pip" if sys.platform == "win32" else "pip3"
    print(f"    {pip_cmd} install cryptography      (zalecana)")
    print(f"    {pip_cmd} install pycryptodome       (alternatywa)")
    print()
    print("  Szczegóły błędów:")
    for lib, err in errors:
        print(f"    {lib}: {err}")
    return None


def run_preflight_checks():
    """
    Uruchamia wszystkie sprawdzenia zależności.
    Zwraca (pyodbc, sql_drivers, encrypt_fn) lub kończy program z instrukcjami.
    """
    print("Sprawdzanie zależności...")
    print()

    all_ok = True
    problems = []

    # 1. Python
    if not check_python_version():
        all_ok = False
        problems.append("Python 3.8+")

    # 2. pyodbc
    if not check_pyodbc():
        all_ok = False
        problems.append("pyodbc")
        # Bez pyodbc nie sprawdzimy driverów — pokaż podsumowanie i wyjdź
        print()
        print(f"Brakuje: {', '.join(problems)}")
        print("Napraw powyższe i uruchom skrypt ponownie.")
        sys.exit(1)

    import pyodbc

    # 3. Drivery ODBC
    sql_drivers = check_odbc_drivers()
    if sql_drivers is None:
        all_ok = False
        problems.append("driver ODBC dla SQL Server")

    # 4. Kryptografia
    encrypt_fn = load_triple_des()
    if encrypt_fn is None:
        all_ok = False
        problems.append("biblioteka kryptograficzna (cryptography lub pycryptodome)")

    if not all_ok:
        print()
        print(f"Brakuje: {', '.join(problems)}")
        print("Napraw powyższe i uruchom skrypt ponownie.")
        sys.exit(1)

    print(f"  Python:  {sys.version.split()[0]}")
    print(f"  pyodbc:  {pyodbc.version}")
    print(f"  Driver:  {sql_drivers[0]}")
    print(f"  Krypto:  OK")
    print()

    return pyodbc, sql_drivers, encrypt_fn


# ═══════════════════════════════════════════════════════════════════════════════
#  ALGORYTM HASHOWANIA HASŁA (wiernie z C# repo)
# ═══════════════════════════════════════════════════════════════════════════════

# Klucz 3DES używany przez enovę (24 bajty) — linia 17 w Form1.cs
PASSWORD_KEY = bytes([
    54, 94, 185, 184, 123, 100, 223, 213,
    253, 51,   5,  87,  27,  64,  88, 111,
    67, 94,  63,  82, 175, 129, 134, 211
])


def guid_to_dotnet_bytes(guid_string: str) -> bytes:
    """
    Konwertuje GUID string na bajty w formacie .NET Guid.ToByteArray().

    .NET Guid używa mixed-endian (linie 229, 231 w Form1.cs):
      - Data1 (4 bajty): little-endian
      - Data2 (2 bajty): little-endian
      - Data3 (2 bajty): little-endian
      - Data4 (8 bajtów): big-endian
    """
    u = uuid.UUID(guid_string)
    b = u.bytes  # big-endian (RFC 4122)

    data1 = struct.pack('<I', struct.unpack('>I', b[0:4])[0])
    data2 = struct.pack('<H', struct.unpack('>H', b[4:6])[0])
    data3 = struct.pack('<H', struct.unpack('>H', b[6:8])[0])
    data4 = b[8:16]

    return data1 + data2 + data3 + data4


def compute_enova_password_hash(db_guid: str, operator_guid: str,
                                new_password: str, encrypt_fn) -> str:
    """
    Oblicza hash hasła w formacie enova365 (linie 226-247 w Form1.cs).

    Algorytm:
    1. Składa bufor: Guid.ToByteArray(dbGuid)
                   + Encoding.Unicode.GetBytes(password)   ← UTF-16 LE
                   + Guid.ToByteArray(opGuid)
    2. MACTripleDES.ComputeHash(bufor):
       - Dopełnia zerami do wielokrotności 8 bajtów
       - Szyfruje 3DES w trybie CBC z zerowym IV
       - Ostatni 8-bajtowy blok szyfrogramu = MAC
    3. ByteArrayToString(mac) → uppercase hex (linie 133-160)
    """
    # Krok 1: Złożenie bufora (linie 229-235)
    buf_db = guid_to_dotnet_bytes(db_guid)
    buf_pass = new_password.encode('utf-16-le')  # Encoding.Unicode = UTF-16 LE
    buf_op = guid_to_dotnet_bytes(operator_guid)
    combined = buf_db + buf_pass + buf_op

    # Krok 2: CBC-MAC z 3DES (linia 237 — passwordDES.ComputeHash)
    block_size = 8
    data = combined
    remainder = len(data) % block_size
    if remainder != 0:
        data = data + b'\x00' * (block_size - remainder)

    iv = b'\x00' * block_size
    ciphertext = encrypt_fn(data, PASSWORD_KEY, iv)
    mac = ciphertext[-block_size:]

    # Krok 3: Uppercase hex (linie 133-160)
    return mac.hex().upper()


# ═══════════════════════════════════════════════════════════════════════════════
#  KOMUNIKACJA Z SQL SERVER
# ═══════════════════════════════════════════════════════════════════════════════

def get_connection(pyodbc, driver, server, use_windows_auth,
                   sql_user="", sql_password="", database="master"):
    """Tworzy połączenie z SQL Server."""
    conn_str = f"DRIVER={{{driver}}};SERVER={server};DATABASE={database};"

    if use_windows_auth:
        conn_str += "Trusted_Connection=yes;"
    else:
        conn_str += f"UID={sql_user};PWD={sql_password};"

    # ODBC Driver 18+ domyślnie wymusza szyfrowanie TLS
    if any(v in driver for v in ['18', '19', '20']):
        conn_str += "TrustServerCertificate=yes;"

    return pyodbc.connect(conn_str, timeout=10)


def list_databases(conn):
    """Pobiera listę baz danych z serwera."""
    cursor = conn.cursor()
    cursor.execute("SELECT name FROM sys.databases ORDER BY name")
    return [row[0] for row in cursor.fetchall()]


def get_db_guid(conn):
    """Pobiera GUID bazy enova z tabeli SystemInfos (linia 81 w Form1.cs)."""
    cursor = conn.cursor()
    cursor.execute("SELECT Value FROM dbo.SystemInfos WHERE Ident = 7")
    row = cursor.fetchone()
    if not row:
        return None
    return row[0]


def get_operators(conn):
    """Pobiera listę operatorów (linie 90-97 w Form1.cs)."""
    cursor = conn.cursor()
    cursor.execute("SELECT Name, Guid FROM dbo.Operators ORDER BY Name")
    return [{"name": row[0], "guid": row[1]} for row in cursor.fetchall()]


def update_password(conn, operator_name, password_hash):
    """Aktualizuje hash hasła operatora (parametryzowane zapytanie)."""
    cursor = conn.cursor()
    cursor.execute(
        "UPDATE dbo.Operators SET Password = ? WHERE Name = ?",
        password_hash, operator_name
    )
    conn.commit()
    return cursor.rowcount


# ═══════════════════════════════════════════════════════════════════════════════
#  INTERAKTYWNY INTERFEJS
# ═══════════════════════════════════════════════════════════════════════════════

def choose_from_list(items, prompt):
    """Wyświetla numerowaną listę i pozwala wybrać element."""
    print(f"\n{prompt}")
    print("-" * 55)
    for i, item in enumerate(items, 1):
        print(f"  {i:3}. {item}")
    print("-" * 55)

    while True:
        raw = input(f"Wybierz numer (1-{len(items)}): ").strip()
        try:
            choice = int(raw)
            if 1 <= choice <= len(items):
                return choice - 1
        except ValueError:
            pass
        print("  Nieprawidłowy numer, spróbuj ponownie.")


def input_server_details(pyodbc, sql_drivers):
    """Zbiera dane serwera SQL od użytkownika i nawiązuje połączenie."""
    print("--- KROK 1: Połączenie z SQL Server ---")
    print()

    # Wybór drivera jeśli jest więcej niż jeden
    if len(sql_drivers) == 1:
        driver = sql_drivers[0]
        print(f"  Driver ODBC: {driver}")
    else:
        idx = choose_from_list(sql_drivers, "Dostępne drivery ODBC:")
        driver = sql_drivers[idx]

    print()
    print("  Przykłady adresu serwera:")
    print("    .\\SQLEXPRESS         lokalna instancja SQLEXPRESS")
    print("    .\\                   lokalna domyślna instancja")
    print("    localhost             lokalna domyślna instancja")
    print("    192.168.1.10\\ENOVA   zdalny serwer z nazwaną instancją")
    print()

    server = input("Adres serwera SQL: ").strip()
    if not server:
        print("  Adres nie może być pusty.")
        sys.exit(1)

    print()
    auth_choice = input("Autoryzacja Windows (Integrated Security)? [T/n]: ").strip().lower()
    use_windows_auth = auth_choice != 'n'

    sql_user = ""
    sql_password = ""
    if not use_windows_auth:
        sql_user = input("Login SQL: ").strip()
        sql_password = getpass.getpass("Hasło SQL: ")

    print()
    print("Łączenie z serwerem...")
    try:
        conn = get_connection(pyodbc, driver, server,
                              use_windows_auth, sql_user, sql_password)
    except Exception as e:
        print(f"\n[BŁĄD] Nie udało się połączyć z serwerem.")
        print(f"       {e}")
        print()
        print("  Sprawdź czy:")
        print("    - SQL Server jest uruchomiony")
        print("    - Adres serwera jest poprawny")
        print("    - Usługa SQL Server Browser jest włączona (dla instancji nazwanych)")
        if use_windows_auth:
            print("    - Twoje konto Windows ma dostęp do SQL Server")
        else:
            print("    - Login i hasło SQL są poprawne")
        sys.exit(1)

    print("  Połączono z serwerem.")
    return conn, driver, server, use_windows_auth, sql_user, sql_password


def main():
    print()
    print("=" * 55)
    print("  enova365 — Reset hasła operatora")
    print("=" * 55)
    print()

    # --- Preflight ---
    pyodbc, sql_drivers, encrypt_fn = run_preflight_checks()

    # --- Krok 1: Połączenie ---
    conn, driver, server, win_auth, sql_user, sql_pass = \
        input_server_details(pyodbc, sql_drivers)

    # --- Krok 2: Wybór bazy ---
    databases = list_databases(conn)
    if not databases:
        print("[BŁĄD] Nie znaleziono żadnych baz danych na serwerze.")
        conn.close()
        sys.exit(1)

    db_index = choose_from_list(
        databases,
        "KROK 2: Wybierz bazę danych enova365:"
    )
    db_name = databases[db_index]
    conn.close()

    # --- Krok 3: Połączenie z wybraną bazą ---
    print(f"\nŁączenie z bazą '{db_name}'...")
    try:
        conn = get_connection(pyodbc, driver, server,
                              win_auth, sql_user, sql_pass, db_name)
    except Exception as e:
        print(f"[BŁĄD] Nie udało się połączyć z bazą '{db_name}': {e}")
        sys.exit(1)

    # Sprawdzenie, czy to baza enova
    db_guid = get_db_guid(conn)
    if not db_guid:
        print()
        print(f"[BŁĄD] Baza '{db_name}' nie wygląda na bazę enova365.")
        print("       Nie znaleziono GUID w tabeli dbo.SystemInfos (Ident=7).")
        print("       Wybierz inną bazę i spróbuj ponownie.")
        conn.close()
        sys.exit(1)

    print(f"  GUID bazy: {db_guid}")

    # Pobranie operatorów
    operators = get_operators(conn)
    if not operators:
        print()
        print(f"[BŁĄD] Brak operatorów w tabeli dbo.Operators bazy '{db_name}'.")
        conn.close()
        sys.exit(1)

    # --- Krok 3b: Wybór operatora ---
    op_names = [op["name"] for op in operators]
    op_index = choose_from_list(op_names, "KROK 3: Wybierz operatora:")
    selected_op = operators[op_index]

    print(f"\n  Operator:       {selected_op['name']}")
    print(f"  GUID operatora: {selected_op['guid']}")

    # --- Krok 4: Nowe hasło ---
    print()
    print("--- KROK 4: Nowe hasło ---")
    print()
    new_password = getpass.getpass("Podaj nowe hasło: ")
    if not new_password:
        print("[BŁĄD] Hasło nie może być puste.")
        conn.close()
        sys.exit(1)

    new_password_confirm = getpass.getpass("Powtórz nowe hasło: ")
    if new_password != new_password_confirm:
        print("[BŁĄD] Hasła nie są identyczne.")
        conn.close()
        sys.exit(1)

    # --- Krok 5: Obliczenie hasha i zapis ---
    password_hash = compute_enova_password_hash(
        db_guid, selected_op["guid"], new_password, encrypt_fn
    )

    print()
    print("  Podsumowanie:")
    print(f"    Baza:     {db_name}")
    print(f"    Operator: {selected_op['name']}")
    print(f"    Hash:     {password_hash}")
    print()

    confirm = input("Czy zapisać nowe hasło? [t/N]: ").strip().lower()
    if confirm != 't':
        print("Anulowano — baza nie została zmieniona.")
        conn.close()
        sys.exit(0)

    try:
        rows = update_password(conn, selected_op["name"], password_hash)
    except Exception as e:
        print(f"[BŁĄD] Nie udało się zaktualizować hasła: {e}")
        conn.close()
        sys.exit(1)
    finally:
        conn.close()

    if rows > 0:
        print()
        print("=" * 55)
        print("  HASŁO ZOSTAŁO ZMIENIONE")
        print()
        print("  Zrestartuj program enova365,")
        print("  żeby zmiana była widoczna.")
        print("=" * 55)
    else:
        print()
        print("[UWAGA] Zapytanie UPDATE nie zmodyfikowało żadnego wiersza.")
        print("        Sprawdź, czy operator nadal istnieje w bazie.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\nPrzerwano przez użytkownika.")
        sys.exit(0)
