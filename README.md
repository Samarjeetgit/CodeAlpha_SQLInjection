# CodeAlpha SQL Injection Secure Login System

This project is a simple secure login system built using Flask and SQLite. The main goal is to demonstrate how basic authentication systems work and how common vulnerabilities like SQL Injection can be prevented in a practical way.

It is not designed as a production-ready system, but as a learning project to understand backend security fundamentals.

---

## Features

* User registration and login system
* Passwords stored securely using hashing (SHA-256 with salt)
* Protection against SQL Injection using parameterized queries
* Simple and clean web interface
* Lightweight database using SQLite

---

## Tech Stack

* Python
* Flask
* SQLite
* HTML, CSS, JavaScript

---

## Project Structure

```
CodeAlpha_SQLInjection/
│── task2.py        # Main Flask application
│── users.db        # SQLite database (auto-created)
│── README.md       # Project documentation
```

---

## How It Works

* When a user registers, the password is not stored directly
* A random salt is generated and combined with the password
* The result is hashed using SHA-256 and stored in the database

During login:

* The stored salt is used again to hash the entered password
* The system compares the hashes instead of raw passwords

SQL Injection is prevented by using parameterized queries instead of directly inserting user input into SQL statements.

---

## Setup Instructions

1. Clone the repository:

```
git clone https://github.com/your-username/CodeAlpha_SQLInjection.git
cd CodeAlpha_SQLInjection
```

2. Create a virtual environment (optional but recommended):

```
python -m venv venv
venv\Scripts\activate
```

3. Install dependencies:

```
pip install flask
```

4. Run the application:

```
python task2.py
```

5. Open in browser:

```
http://127.0.0.1:5001
```

---

## Important Notes

* This project uses SHA-256 hashing, which is good for learning, but in real-world applications, libraries like bcrypt or argon2 should be used
* The database is local and not suitable for production use
* There is no session management or authentication tokens implemented

---

## Learning Outcomes

* Understanding how login systems work
* Difference between encryption and hashing
* Basics of secure password storage
* How SQL Injection happens and how to prevent it
* Working with Flask and SQLite



## Future Improvements

* Add JWT or session-based authentication
* Use bcrypt for stronger password hashing
* Add rate limiting to prevent brute force attacks
* Improve UI and error handling
* Deploy on a cloud platform
