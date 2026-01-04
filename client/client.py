import requests
import json
import urllib3

urllib3.disable_warnings()  # prevent SSL warnings

SERVER = "https://localhost:5000"


def post(endpoint, payload):
    try:
        res = requests.post(
            f"{SERVER}{endpoint}",
            json=payload,
            verify=False  # allow self-signed SSL
        )
        return res.json()
    except Exception as e:
        return {"error": str(e)}


def register_user():
    print("\n--- REGISTER USER ---")
    username = input("Enter username: ")
    password = input("Enter password: ")
    role = input("Role (admin/user/guest) [default=user]: ") or "user"

    res = post("/register", {"username": username, "password": password, "role": role})
    print(json.dumps(res, indent=2))


def login():
    print("\n--- LOGIN ---")
    username = input("Username: ")
    password = input("Password: ")

    res = post("/login", {"username": username, "password": password})
    print(json.dumps(res, indent=2))


def submit_data():
    print("\n--- SUBMIT SECURE DATA ---")
    username = input("Username: ")
    password = input("Password: ")

    plaintext = input("Enter description: ")
    sensitive = input("Enter sensitive data: ")

    res = post("/data/submit", {
        "username": username, "password": password,
        "plaintext": plaintext, "sensitive": sensitive
    })
    print(json.dumps(res, indent=2))


def view_record():
    print("\n--- VIEW RECORD ---")
    username = input("Username: ")
    password = input("Password: ")
    entry_id = input("Record ID: ")

    res = post(f"/data/view/{entry_id}", {"username": username, "password": password})
    print(json.dumps(res, indent=2))


def list_records():
    print("\n--- LIST ALL RECORDS ---")
    username = input("Username: ")
    password = input("Password: ")

    res = post("/data/list", {"username": username, "password": password})
    print(json.dumps(res, indent=2))


def main_menu():
    while True:
        print("\n==============================")
        print("1. Register User")
        print("2. Login")
        print("3. Submit Secure Data")
        print("4. View Record by ID")
        print("5. List All Records")
        print("0. EXIT")
        choice = input("\nEnter option: ")

        match choice:
            case "1": register_user()
            case "2": login()
            case "3": submit_data()
            case "4": view_record()
            case "5": list_records()
            case "0": break
            case _: print("Invalid option")


if __name__ == "__main__":
    main_menu()
