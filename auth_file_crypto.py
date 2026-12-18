
import os
import tkinter as tk
from tkinter import filedialog, messagebox
from tkinter import ttk

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidTag


# Encryption settings
MAGIC = b"AFES2"
SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32
PBKDF2_ITERATIONS = 200_000
TAG_SIZE = 16


def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a 256-bit key from the password and random salt."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=PBKDF2_ITERATIONS
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_file(input_path, output_path, password):
    """Encrypt a file and save it in the AFES2 format."""
    with open(input_path, "rb") as file:
        plaintext = file.read()

    # Store the original filename so decryption can recover it.
    filename = os.path.basename(input_path).encode("utf-8")

    if not filename or len(filename) > 65535:
        raise ValueError("The filename is too long or invalid.")

    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = derive_key(password, salt)

    # AES-GCM authenticates the original filename as well as the data.
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, filename)

    # Format: MAGIC | SALT | NONCE | NAME LENGTH | NAME | CIPHERTEXT+TAG
    encrypted_data = (
        MAGIC
        + salt
        + nonce
        + len(filename).to_bytes(2, "big")
        + filename
        + ciphertext
    )

    # Exclusive creation avoids silently overwriting an existing file.
    with open(output_path, "xb") as file:
        file.write(encrypted_data)


def decrypt_file(input_path, output_path, password):
    """Authenticate and decrypt a file; create output only on success."""
    with open(input_path, "rb") as file:
        data = file.read()

    header_size = len(MAGIC) + SALT_SIZE + NONCE_SIZE + 2

    if len(data) < header_size + 1 + TAG_SIZE or data[:len(MAGIC)] != MAGIC:
        raise ValueError(
            "This is not a valid AFES2 encrypted file, or it is incomplete."
        )

    position = len(MAGIC)

    salt = data[position:position + SALT_SIZE]
    position += SALT_SIZE

    nonce = data[position:position + NONCE_SIZE]
    position += NONCE_SIZE

    filename_length = int.from_bytes(data[position:position + 2], "big")
    position += 2

    if filename_length == 0:
        raise ValueError("The encrypted file does not contain a valid filename.")

    if len(data) < position + filename_length + TAG_SIZE:
        raise ValueError("The encrypted file is incomplete or damaged.")

    filename_bytes = data[position:position + filename_length]
    position += filename_length

    try:
        original_filename = filename_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("The stored filename is invalid.")

    # Use only the filename, never a path stored inside the encrypted file.
    original_filename = os.path.basename(
        original_filename.replace("\\", "/")
    )

    if not original_filename or original_filename in (".", ".."):
        raise ValueError("The stored filename is invalid.")

    ciphertext = data[position:]
    key = derive_key(password, salt)
    aesgcm = AESGCM(key)

    # No output file is opened until authentication succeeds.
    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, filename_bytes)
    except InvalidTag:
        raise ValueError(
            "Authentication failed. The password may be wrong, "
            "or the encrypted file may have been modified."
        )

    # Exclusive creation prevents overwriting an existing file.
    with open(output_path, "xb") as file:
        file.write(plaintext)

    return original_filename


class AuthenticatedFileEncryptionApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Authenticated File Encryption System")
        self.root.geometry("570x390")
        self.root.minsize(500, 350)

        self.selected_file = tk.StringVar(value="No file selected")
        self.password = tk.StringVar()
        self.status = tk.StringVar(value="Select a file to begin.")

        self.build_interface()

    def build_interface(self):
        main = ttk.Frame(self.root, padding=22)
        main.pack(fill="both", expand=True)

        ttk.Label(
            main,
            text="Authenticated File Encryption System",
            font=("Segoe UI", 15, "bold")
        ).pack(anchor="w", pady=(0, 6))

        ttk.Label(
            main,
            text="Encrypt and decrypt files using AES-256-GCM."
        ).pack(anchor="w", pady=(0, 18))

        ttk.Button(
            main,
            text="Choose File",
            command=self.choose_file
        ).pack(anchor="w")

        ttk.Label(
            main,
            textvariable=self.selected_file,
            wraplength=510
        ).pack(anchor="w", pady=(8, 18))

        ttk.Label(main, text="Password").pack(anchor="w")

        password_frame = ttk.Frame(main)
        password_frame.pack(fill="x", pady=(5, 18))

        self.password_entry = ttk.Entry(
            password_frame,
            textvariable=self.password,
            show="*"
        )
        self.password_entry.pack(side="left", fill="x", expand=True)

        self.show_password = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            password_frame,
            text="Show",
            variable=self.show_password,
            command=self.toggle_password
        ).pack(side="left", padx=(8, 0))

        buttons = ttk.Frame(main)
        buttons.pack(fill="x", pady=(0, 16))

        ttk.Button(
            buttons,
            text="Encrypt File",
            command=self.encrypt_selected_file
        ).pack(side="left", fill="x", expand=True, padx=(0, 6))

        ttk.Button(
            buttons,
            text="Decrypt File",
            command=self.decrypt_selected_file
        ).pack(side="left", fill="x", expand=True, padx=(6, 0))

        ttk.Separator(main).pack(fill="x", pady=(0, 12))

        ttk.Label(
            main,
            textvariable=self.status,
            wraplength=510
        ).pack(anchor="w")

        ttk.Label(
            main,
            text="Keep your password safe. It cannot be recovered by this app.",
            wraplength=510
        ).pack(anchor="w", pady=(12, 0))

    def toggle_password(self):
        self.password_entry.configure(
            show="" if self.show_password.get() else "*"
        )

    def choose_file(self):
        path = filedialog.askopenfilename(
            title="Select a file"
        )

        if path:
            self.selected_file.set(path)
            self.status.set("File selected. Enter your password.")

    def get_password(self):
        password = self.password.get()

        if not password:
            messagebox.showwarning(
                "Password required",
                "Enter a password before continuing."
            )
            return None

        return password

    def encrypt_selected_file(self):
        input_path = self.selected_file.get()

        if not os.path.isfile(input_path):
            messagebox.showwarning(
                "Select a file",
                "Choose an existing file first."
            )
            return

        password = self.get_password()
        if password is None:
            return

        default_name = os.path.basename(input_path) + ".enc"

        output_path = filedialog.asksaveasfilename(
            title="Save encrypted file",
            initialfile=default_name,
            defaultextension=".enc",
            filetypes=[("Encrypted files", "*.enc"), ("All files", "*.*")]
        )

        if not output_path:
            self.status.set("Encryption cancelled.")
            return

        if os.path.abspath(output_path) == os.path.abspath(input_path):
            messagebox.showerror(
                "Invalid output",
                "The encrypted file must not overwrite the original."
            )
            return

        if os.path.exists(output_path):
            messagebox.showerror(
                "File already exists",
                "Choose a new output filename. Existing files will not be overwritten."
            )
            return

        try:
            encrypt_file(input_path, output_path, password)
        except Exception as error:
            messagebox.showerror(
                "Encryption failed",
                str(error)
            )
            self.status.set("Encryption failed.")
            return

        self.status.set("Encryption completed successfully.")
        messagebox.showinfo(
            "Encryption successful",
            f"Encrypted file saved to:\n{output_path}\n\n"
            "Your original file has not been deleted."
        )

    def decrypt_selected_file(self):
        input_path = self.selected_file.get()

        if not os.path.isfile(input_path):
            messagebox.showwarning(
                "Select a file",
                "Choose an encrypted file first."
            )
            return

        password = self.get_password()
        if password is None:
            return

        try:
            # Read and validate the stored filename before choosing output.
            with open(input_path, "rb") as file:
                header = file.read(len(MAGIC) + SALT_SIZE + NONCE_SIZE + 2)

            expected_header_size = len(MAGIC) + SALT_SIZE + NONCE_SIZE + 2
            if (
                len(header) != expected_header_size
                or header[:len(MAGIC)] != MAGIC
            ):
                raise ValueError(
                    "This is not a valid AFES2 encrypted file."
                )

            name_length = int.from_bytes(header[-2:], "big")
            with open(input_path, "rb") as file:
                file.seek(expected_header_size)
                filename_bytes = file.read(name_length)

            if len(filename_bytes) != name_length or name_length == 0:
                raise ValueError("The encrypted file is incomplete.")

            original_filename = filename_bytes.decode("utf-8")
            original_filename = os.path.basename(
                original_filename.replace("\\", "/")
            )

        except (OSError, UnicodeDecodeError, ValueError) as error:
            messagebox.showerror("Cannot open encrypted file", str(error))
            return

        output_path = filedialog.asksaveasfilename(
            title="Save decrypted file",
            initialfile=original_filename,
            filetypes=[("All files", "*.*")]
        )

        if not output_path:
            self.status.set("Decryption cancelled.")
            return

        if os.path.abspath(output_path) == os.path.abspath(input_path):
            messagebox.showerror(
                "Invalid output",
                "The recovered file must not overwrite the encrypted file."
            )
            return

        if os.path.exists(output_path):
            messagebox.showerror(
                "File already exists",
                "Choose a new output filename. Existing files will not be overwritten."
            )
            return

        try:
            decrypt_file(input_path, output_path, password)
        except Exception as error:
            messagebox.showerror(
                "Decryption failed",
                str(error)
            )
            self.status.set("Decryption failed. No recovered file was saved.")
            return

        self.status.set("Decryption completed successfully.")
        messagebox.showinfo(
            "Decryption successful",
            f"Recovered file saved to:\n{output_path}"
        )


if __name__ == "__main__":
    root = tk.Tk()
    app = AuthenticatedFileEncryptionApp(root)
    root.mainloop()
