import bcrypt
import os

# File where user data will be stored
USER_DATA_FILE = "users.txt"

#HASHING FUNCTION
def hash_password(password):
    """
    Turns a normal password into a secure hashed password.
    """
    password_bytes = password.encode()          # change text to bytes
    salt = bcrypt.gensalt()                     # create random salt
    hashed = bcrypt.hashpw(password_bytes, salt) # hash the password
    return hashed.decode()                      # return text version of hash


#password verification
def verify_password(password, hashed_password):
    """
    Checks if a password matches the stored hash.
    """
    password_bytes = password.encode()
    hashed_bytes = hashed_password.encode()
    return bcrypt.checkpw(password_bytes, hashed_bytes)


#check if username ecists
def user_exists(username):
    """
    Looks through the text file to see if the username is already used.
    """
    if not os.path.exists(USER_DATA_FILE):
        return False

    with open(USER_DATA_FILE, "r") as file:
        for line in file:
            saved_username = line.strip().split(",")[0]
            if saved_username == username:
                return True
    return False


#new user register 
def register_user(username, password):
    """
    Saves a new username and hashed password in the file.
    """
    if user_exists(username):
        print("Error: Username already exists.")
        return False

    hashed = hash_password(password)

    with open(USER_DATA_FILE, "a") as file:
        file.write(username + "," + hashed + "\n")

    print("Success: User registered!")
    return True


#login user
def login_user(username, password):
    """
    Checks if the username exists and if the password is correct.
    """
    if not os.path.exists(USER_DATA_FILE):
        print("No users are registered yet.")
        return False

    with open(USER_DATA_FILE, "r") as file:
        for line in file:
            saved_username, saved_hash = line.strip().split(",")

            if saved_username == username:
                # Username matched. Now check password.
                if verify_password(password, saved_hash):
                    print("Login successful! Welcome,", username)
                    return True
                else:
                    print("Error: Wrong password.")
                    return False

    print("Error: Username not found.")
    return False



def validate_username(username):
    if len(username) < 3:
        return False, "Username must be at least 3 characters."
    return True, ""


def validate_password(password):
    if len(password) < 6:
        return False, "Password must be at least 6 characters."
    return True, ""


#display menu
def display_menu():
    print("\n=== SIMPLE AUTHENTICATION SYSTEM ===")
    print("1. Register")
    print("2. Login")
    print("3. Exit")
    print("====================================")


#main program
def main():
    print("Welcome to the Authentication System!")

    while True:
        display_menu()
        choice = input("Choose an option: ")

        #registration
        if choice == "1":
            print("\n--- REGISTER ---")
            username = input("Enter a username: ")

            valid, msg = validate_username(username)
            if not valid:
                print("Error:", msg)
                continue

            password = input("Enter a password: ")

            valid, msg = validate_password(password)
            if not valid:
                print("Error:", msg)
                continue

            password_confirm = input("Confirm password: ")
            if password != password_confirm:
                print("Error: Passwords do not match.")
                continue

            register_user(username, password)

        #login
        elif choice == "2":
            print("\n--- LOGIN ---")
            username = input("Username: ")
            password = input("Password: ")

            login_user(username, password)

        #exit
        elif choice == "3":
            print("Goodbye!")
            break

        else:
            print("Invalid option, please try again.")


#start program
if __name__ == "__main__":
    main()