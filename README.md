# 🔐 Authenticated File Encryption System

A Python-based file encryption and decryption application designed to protect confidential files using modern cryptographic techniques.

## 📌 Project Overview

The Authenticated File Encryption System is a security-focused Python project that allows users to encrypt and decrypt files securely using password-based key derivation and authenticated encryption.

The system uses **AES-256-GCM** for encryption and **PBKDF2** for deriving encryption keys from user passwords. It also uses SHA-256 hashing for file verification and comparison during testing.

The application includes a graphical user interface (GUI) that makes file encryption and decryption easier to perform.

## 🎯 Objectives

- Protect confidential files from unauthorized access.
- Implement secure password-based encryption.
- Maintain data confidentiality and authenticity.
- Detect unauthorized modifications to encrypted files.
- Provide a simple graphical interface for users.

## 🚀 Features

- **AES-256-GCM Encryption:** Encrypts files using authenticated encryption.
- **PBKDF2 Key Derivation:** Derives encryption keys from user-provided passwords.
- **SHA-256 Hashing:** Supports file verification and comparison.
- **File Encryption:** Converts readable files into encrypted output.
- **File Decryption:** Recovers original files using the correct password.
- **Authentication:** Detects incorrect passwords and tampered encrypted data.
- **Graphical User Interface:** Provides file selection and password input options.
- **Error Handling:** Displays appropriate messages when authentication fails.

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| Python | Core programming language |
| AES-256-GCM | Authenticated file encryption |
| PBKDF2 | Password-based key derivation |
| SHA-256 | Cryptographic hashing |
| Cryptography Library | Cryptographic implementation |
| GUI | User interaction |

## ⚙️ How It Works

1. The user selects a file to encrypt.
2. The user enters a password.
3. PBKDF2 derives an encryption key from the password and salt.
4. AES-256-GCM encrypts the selected file.
5. The encrypted file is saved.
6. During decryption, the user selects the encrypted file and enters the password.
7. The system derives the key and authenticates the encrypted data.
8. If authentication succeeds, the original file is recovered.
9. If the password is incorrect or the encrypted data has been modified, authentication fails.

## 🔒 Security Features

- AES-256-GCM authenticated encryption.
- Password-based encryption key derivation using PBKDF2.
- Authentication tag verification.
- Detection of encrypted-file tampering.
- No recovery of plaintext when authentication fails.

## 💻 Installation and Setup

### Prerequisites

- Python 3.x
- pip (Python package manager)

### Step 1: Clone the repository

```bash
git clone https://github.com/sana2006-dotcom/Authenticated-File-Encryption-System.git
```

### Step 2: Navigate to the project directory

```bash
cd Authenticated-File-Encryption-System
```

### Step 3: Install dependencies

```bash
pip install cryptography
```

### Step 4: Run the application

```bash
python auth_file_crypto.py
```

## 🧪 Testing

The application was tested with the following scenarios:

- Successful file encryption.
- Successful file decryption.
- Verification that the recovered file matches the original.
- Incorrect password handling.
- Detection of encrypted-file tampering.
- Prevention of plaintext recovery when authentication fails.

## 📂 Project Structure

```text
Authenticated-File-Encryption-System/
│
├── auth_file_crypto.py
├── README.md
└── screenshots/
```

The structure above is illustrative. Additional files may be included depending on the final project version.

## 🔮 Future Improvements

- Support for multiple file formats.
- Batch file encryption and decryption.
- Improved password strength validation.
- Secure key management enhancements.
- Progress indicators for large files.
- Additional GUI improvements.

 👨‍💻 Author

**Sana Badager**

Computer Science Student | Aspiring AI Engineer

📜 License

This project is available for educational and learning purposes. All rights reserved unless a separate license is added.
