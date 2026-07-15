import os
import json
import hashlib
import hmac
import struct
import base64
import time
import string
import random
import customtkinter as ctk

# Configure theme and scaling
ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")

# Constants
ACCOUNTS_FILE = os.path.join("data", "accounts.json")
SALT_LENGTH = 16
HASH_ITERATIONS = 100000

# Ensure data directory exists
os.makedirs("data", exist_ok=True)
if not os.path.exists(ACCOUNTS_FILE):
    with open(ACCOUNTS_FILE, "w") as f:
        json.dump({}, f)


# ==========================================================================
# CRYPTOGRAPHY & SECURITY LOGIC
# ==========================================================================

def hash_password(password: str, salt: bytes = None) -> tuple[str, str]:
    """Generates a salt and returns (salt_hex, hash_hex) using PBKDF2-HMAC-SHA256."""
    if salt is None:
        salt = os.urandom(SALT_LENGTH)
    key = hashlib.pbkdf2_hmac(
        'sha256',
        password.encode('utf-8'),
        salt,
        HASH_ITERATIONS
    )
    return salt.hex(), key.hex()


def verify_password(stored_salt_hex: str, stored_key_hex: str, provided_password: str) -> bool:
    """Verifies a password against the stored salt and hash using constant-time comparison."""
    salt = bytes.fromhex(stored_salt_hex)
    _, new_key_hex = hash_password(provided_password, salt)
    return hmac.compare_digest(stored_key_hex, new_key_hex)


def register_user(username: str, password: str) -> tuple[bool, str]:
    """Registers a new user after validation. Hashes password securely."""
    username = username.strip().lower()
    if not username or not password:
        return False, "Username and password cannot be empty."
    if len(password) < 8:
        return False, "Password must be at least 8 characters."
        
    try:
        with open(ACCOUNTS_FILE, "r") as f:
            accounts = json.load(f)
    except Exception:
        accounts = {}

    if username in accounts:
        return False, "Username already exists."

    salt_hex, hash_hex = hash_password(password)
    accounts[username] = {
        "salt": salt_hex,
        "hash": hash_hex,
        "created_at": time.time()
    }

    with open(ACCOUNTS_FILE, "w") as f:
        json.dump(accounts, f, indent=4)

    return True, "Registration successful."


def authenticate_user(username: str, password: str) -> bool:
    """Checks credentials against the stored database."""
    username = username.strip().lower()
    try:
        with open(ACCOUNTS_FILE, "r") as f:
            accounts = json.load(f)
    except Exception:
        return False

    if username not in accounts:
        return False

    user_data = accounts[username]
    return verify_password(user_data["salt"], user_data["hash"], password)


# ==========================================================================
# PURE PYTHON TOTP (RFC 6238)
# ==========================================================================

def get_totp_token(secret: str) -> str:
    """Calculates a 6-digit rolling TOTP code for a given Base32 secret key."""
    try:
        # Normalize and pad secret key
        secret = secret.replace(" ", "").upper()
        # Add required Base32 padding if missing
        secret += '=' * ((8 - len(secret) % 8) % 8)
        key = base64.b32decode(secret, casefold=True)
        
        # Calculate 30-second time interval
        time_counter = int(time.time() / 30)
        msg = struct.pack(">Q", time_counter)
        
        # Calculate HMAC-SHA1 (RFC 4226 requires HMAC-SHA1)
        hmac_hash = hmac.new(key, msg, digestmod=hashlib.sha1).digest()
        
        # Dynamic truncation (RFC 4226)
        offset = hmac_hash[-1] & 0x0F
        code_bytes = hmac_hash[offset:offset+4]
        code = struct.unpack(">I", code_bytes)[0] & 0x7FFFFFFF
        code = code % 1000000
        
        return f"{code:06d}"
    except Exception:
        return "000000"


# ==========================================================================
# PASSWORD STRENGTH CALCULATOR
# ==========================================================================

def evaluate_strength(password: str) -> tuple[float, str, str, list[tuple[bool, str]]]:
    """Analyzes password complexity and returns (score 0-1, label, color_hex, rules_status)."""
    if not password:
        return 0.0, "Empty", "#5A5A5F", [(False, "At least 8 characters"), (False, "Uppercase letters"), (False, "Lowercase letters"), (False, "Numbers"), (False, "Symbols (!@#$%^&*)")]
        
    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(c in string.punctuation for c in password)
    length = len(password)
    
    rules = [
        (length >= 8, f"At least 8 characters (Current: {length})"),
        (has_upper, "Contains uppercase letters (A-Z)"),
        (has_lower, "Contains lowercase letters (a-z)"),
        (has_digit, "Contains numbers (0-9)"),
        (has_symbol, "Contains symbols (!@#$%^&*)")
    ]
    
    # BUG FIX: only count rules where passed=True (previously counted all 5 always)
    passed_checks = sum(1 for passed, _ in rules if passed)
    
    if length < 8:
        return 0.15, "Too Short", "#ff4a4a", rules
    
    # Evaluate score and color
    if passed_checks <= 2:
        return 0.35, "Weak", "#ff6b6b", rules
    elif passed_checks == 3:
        return 0.55, "Moderate", "#ffa801", rules
    elif passed_checks == 4:
        return 0.75, "Good", "#ffd32a", rules
    else: # All 5 passed
        if length >= 14:
            return 1.0, "Excellent", "#05c46b", rules
        return 0.9, "Strong", "#0be881", rules


# ==========================================================================
# MAIN APPLICATION CLASS
# ==========================================================================

class AuthenticatorApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        
        self.title("Aether Authenticator Studio")
        self.geometry("640x580")
        self.resizable(True, True)
        self.minsize(580, 500)
        
        self.current_user = None
        self.totp_loop_running = False
        
        # Initialize container frame
        self.main_container = ctk.CTkFrame(self, corner_radius=0, fg_color="transparent")
        self.main_container.pack(fill="both", expand=True, padx=20, pady=20)
        
        self.show_login_screen()

    def clear_container(self):
        """Destroys all widgets in the main container."""
        for widget in self.main_container.winfo_children():
            widget.destroy()

    def show_login_screen(self):
        """Displays the Login / Registration screen."""
        self.clear_container()
        self.totp_loop_running = False
        
        # Title Label
        title_label = ctk.CTkLabel(
            self.main_container, 
            text="AETHER AUTHENTICATOR", 
            font=ctk.CTkFont(family="Helvetica", size=24, weight="bold"),
            text_color="#d4af37"
        )
        title_label.pack(pady=(20, 10))
        
        subtitle_label = ctk.CTkLabel(
            self.main_container,
            text="Secure Vault & Multi-Factor Desktop Node",
            font=ctk.CTkFont(family="Helvetica", size=12),
            text_color="#8a8a8f"
        )
        subtitle_label.pack(pady=(0, 20))

        # Card Frame
        card = ctk.CTkFrame(self.main_container, corner_radius=12, width=400, height=350)
        card.pack(pady=10, padx=50, fill="both", expand=True)
        
        # Tabview inside card
        tabview = ctk.CTkTabview(card, width=380, height=320)
        tabview.pack(padx=20, pady=20, fill="both", expand=True)
        tab_login = tabview.add("Sign In")
        tab_register = tabview.add("Sign Up")
        
        # --- LOGIN TAB WIDGETS ---
        login_user_var = ctk.StringVar()
        login_pass_var = ctk.StringVar()
        
        ctk.CTkLabel(tab_login, text="Username", font=ctk.CTkFont(weight="bold")).pack(anchor="w", pady=(10, 2))
        login_user_entry = ctk.CTkEntry(tab_login, textvariable=login_user_var, placeholder_text="Enter username", width=300)
        login_user_entry.pack(pady=(0, 10))
        
        ctk.CTkLabel(tab_login, text="Password", font=ctk.CTkFont(weight="bold")).pack(anchor="w", pady=(5, 2))
        login_pass_entry = ctk.CTkEntry(tab_login, textvariable=login_pass_var, show="*", placeholder_text="Enter password", width=300)
        login_pass_entry.pack(pady=(0, 20))
        
        login_status_label = ctk.CTkLabel(tab_login, text="", text_color="#ff4a4a")
        login_status_label.pack(pady=(0, 10))
        
        def handle_login():
            user = login_user_var.get()
            pw = login_pass_var.get()
            if authenticate_user(user, pw):
                self.current_user = user
                self.show_dashboard_screen()
            else:
                login_status_label.configure(text="Invalid username or password.", text_color="#ff4a4a")

        login_btn = ctk.CTkButton(tab_login, text="Sign In", command=handle_login, fg_color="#d4af37", text_color="#000", hover_color="#c5a028", font=ctk.CTkFont(weight="bold"))
        login_btn.pack(pady=5)
        
        # --- REGISTER TAB WIDGETS ---
        reg_user_var = ctk.StringVar()
        reg_pass_var = ctk.StringVar()
        reg_confirm_var = ctk.StringVar()
        
        ctk.CTkLabel(tab_register, text="Create Username", font=ctk.CTkFont(weight="bold")).pack(anchor="w", pady=(5, 2))
        reg_user_entry = ctk.CTkEntry(tab_register, textvariable=reg_user_var, placeholder_text="Choose username", width=300)
        reg_user_entry.pack(pady=(0, 10))
        
        ctk.CTkLabel(tab_register, text="Create Password", font=ctk.CTkFont(weight="bold")).pack(anchor="w", pady=(5, 2))
        reg_pass_entry = ctk.CTkEntry(tab_register, textvariable=reg_pass_var, show="*", placeholder_text="Min 8 characters", width=300)
        reg_pass_entry.pack(pady=(0, 10))
        
        ctk.CTkLabel(tab_register, text="Confirm Password", font=ctk.CTkFont(weight="bold")).pack(anchor="w", pady=(5, 2))
        reg_confirm_entry = ctk.CTkEntry(tab_register, textvariable=reg_confirm_var, show="*", placeholder_text="Repeat password", width=300)
        reg_confirm_entry.pack(pady=(0, 15))
        
        reg_status_label = ctk.CTkLabel(tab_register, text="", text_color="#ff4a4a")
        reg_status_label.pack(pady=(0, 10))
        
        def handle_register():
            user = reg_user_var.get()
            pw = reg_pass_var.get()
            confirm = reg_confirm_var.get()
            
            if pw != confirm:
                reg_status_label.configure(text="Passwords do not match.", text_color="#ff4a4a")
                return
                
            success, msg = register_user(user, pw)
            if success:
                reg_status_label.configure(text=msg, text_color="#2ebd59")
                # Clear fields
                reg_user_var.set("")
                reg_pass_var.set("")
                reg_confirm_var.set("")
            else:
                reg_status_label.configure(text=msg, text_color="#ff4a4a")

        register_btn = ctk.CTkButton(tab_register, text="Create Account", command=handle_register, fg_color="#d4af37", text_color="#000", hover_color="#c5a028", font=ctk.CTkFont(weight="bold"))
        register_btn.pack(pady=5)

    def show_dashboard_screen(self):
        """Displays the Main Dashboard after successful authentication."""
        self.clear_container()
        
        # Header Row
        header_frame = ctk.CTkFrame(self.main_container, fg_color="transparent")
        header_frame.pack(fill="x", pady=(5, 15))
        
        welcome_label = ctk.CTkLabel(
            header_frame, 
            text=f"Welcome, {self.current_user.upper()}", 
            font=ctk.CTkFont(family="Helvetica", size=18, weight="bold")
        )
        welcome_label.pack(side="left")
        
        logout_btn = ctk.CTkButton(
            header_frame, 
            text="Lock & Log Out", 
            command=self.show_login_screen,
            width=120,
            fg_color="#3a3b3c",
            hover_color="#ff4a4a",
            font=ctk.CTkFont(size=11, weight="bold")
        )
        logout_btn.pack(side="right")

        # Tabview for Dashboard Features
        self.tabview = ctk.CTkTabview(self.main_container, corner_radius=12)
        self.tabview.pack(fill="both", expand=True)
        
        self.tab_analyzer = self.tabview.add("Strength Analyzer")
        self.tab_generator = self.tabview.add("Password Generator")
        self.tab_totp = self.tabview.add("2FA Authenticator")
        
        self.setup_analyzer_tab()
        self.setup_generator_tab()
        self.setup_totp_tab()

    # --- TAB 1: STRENGTH ANALYZER ---
    def setup_analyzer_tab(self):
        # Subtitle
        ctk.CTkLabel(
            self.tab_analyzer, 
            text="Type a password to test its cryptographic resilience:", 
            text_color="#a0a0a5",
            font=ctk.CTkFont(size=12)
        ).pack(anchor="w", pady=(10, 10))
        
        # Input Frame
        input_frame = ctk.CTkFrame(self.tab_analyzer, fg_color="transparent")
        input_frame.pack(fill="x", pady=5)
        
        self.test_password_var = ctk.StringVar()
        self.analyzer_entry = ctk.CTkEntry(
            input_frame,
            textvariable=self.test_password_var,
            placeholder_text="Enter password here...",
            show="*",  # BUG FIX: must set initial show state so toggle works correctly
            font=ctk.CTkFont(size=14)
        )
        self.analyzer_entry.pack(side="left", fill="x", expand=True, padx=(0, 10))
        
        def toggle_pass_visibility():
            if self.analyzer_entry.cget("show") == "*":
                self.analyzer_entry.configure(show="")
                show_btn.configure(text="Hide")
            else:
                self.analyzer_entry.configure(show="*")
                show_btn.configure(text="Show")

        show_btn = ctk.CTkButton(input_frame, text="Show", width=60, command=toggle_pass_visibility)
        show_btn.pack(side="left")
        
        # Strength Meter Label
        self.strength_meter_label = ctk.CTkLabel(
            self.tab_analyzer,
            text="Strength: Empty",
            font=ctk.CTkFont(weight="bold", size=14),
            text_color="#5A5A5F"
        )
        self.strength_meter_label.pack(anchor="w", pady=(20, 5))
        
        # Progress Bar
        self.strength_progress = ctk.CTkProgressBar(self.tab_analyzer, height=10)
        self.strength_progress.pack(fill="x", pady=(0, 20))
        self.strength_progress.set(0.0)
        
        # Rules Grid Frame
        self.rules_frame = ctk.CTkFrame(self.tab_analyzer, fg_color="transparent")
        self.rules_frame.pack(fill="both", expand=True)
        
        self.rule_labels = []
        # Pre-create rule labels (we have 5 rules)
        for i in range(5):
            lbl = ctk.CTkLabel(
                self.rules_frame, 
                text="", 
                font=ctk.CTkFont(size=12),
                anchor="w"
            )
            lbl.pack(fill="x", pady=4)
            self.rule_labels.append(lbl)

        # Trigger logic on trace key input
        self.test_password_var.trace_add("write", lambda *args: self.update_strength_ui())
        self.update_strength_ui()

    def update_strength_ui(self):
        pw = self.test_password_var.get()
        score, label, color, rules = evaluate_strength(pw)
        
        self.strength_meter_label.configure(text=f"Strength: {label}", text_color=color)
        self.strength_progress.set(score)
        self.strength_progress.configure(progress_color=color)
        
        for idx, (passed, description) in enumerate(rules):
            symbol = "✔" if passed else "✖"
            text_col = "#2ebd59" if passed else "#ff4a4a"
            self.rule_labels[idx].configure(text=f"{symbol}  {description}", text_color=text_col)

    # --- TAB 2: SECURE GENERATOR ---
    def setup_generator_tab(self):
        ctk.CTkLabel(
            self.tab_generator, 
            text="Generate a highly resilient secure password on-the-fly:", 
            text_color="#a0a0a5",
            font=ctk.CTkFont(size=12)
        ).pack(anchor="w", pady=(10, 15))
        
        # Config options row
        options_frame = ctk.CTkFrame(self.tab_generator, fg_color="transparent")
        options_frame.pack(fill="x", pady=5)
        
        # Left side - Slider
        slider_frame = ctk.CTkFrame(options_frame, fg_color="transparent")
        slider_frame.pack(side="left", padx=(0, 20))
        
        self.length_label_var = ctk.StringVar(value="Length: 16")
        ctk.CTkLabel(slider_frame, textvariable=self.length_label_var, font=ctk.CTkFont(weight="bold")).pack(anchor="w")
        
        self.slider_var = ctk.DoubleVar(value=16)
        def on_slider_move(val):
            self.length_label_var.set(f"Length: {int(float(val))}")
            
        slider = ctk.CTkSlider(slider_frame, from_=8, to=32, variable=self.slider_var, command=on_slider_move, width=200)
        slider.pack(pady=10)
        
        # Right side - Checkboxes
        checks_frame = ctk.CTkFrame(options_frame, fg_color="transparent")
        checks_frame.pack(side="left", padx=10)
        
        self.cb_upper = ctk.CTkCheckBox(checks_frame, text="Include Uppercase (A-Z)", height=20)
        self.cb_upper.pack(anchor="w", pady=2)
        self.cb_upper.select()
        
        self.cb_lower = ctk.CTkCheckBox(checks_frame, text="Include Lowercase (a-z)", height=20)
        self.cb_lower.pack(anchor="w", pady=2)
        self.cb_lower.select()
        
        self.cb_num = ctk.CTkCheckBox(checks_frame, text="Include Numbers (0-9)", height=20)
        self.cb_num.pack(anchor="w", pady=2)
        self.cb_num.select()
        
        self.cb_sym = ctk.CTkCheckBox(checks_frame, text="Include Symbols (!@#$)", height=20)
        self.cb_sym.pack(anchor="w", pady=2)
        self.cb_sym.select()
        
        # Output Row
        self.generated_pw_var = ctk.StringVar()
        output_frame = ctk.CTkFrame(self.tab_generator, fg_color="transparent")
        output_frame.pack(fill="x", pady=25)
        
        output_entry = ctk.CTkEntry(
            output_frame, 
            textvariable=self.generated_pw_var, 
            placeholder_text="Click Generate...", 
            width=360,
            font=ctk.CTkFont(family="Courier", size=14)
        )
        output_entry.pack(side="left", padx=(0, 10))
        
        def copy_password():
            pw = self.generated_pw_var.get()
            if pw:
                self.clipboard_clear()
                self.clipboard_append(pw)
                orig_fg = copy_btn.cget("fg_color")
                copy_btn.configure(text="Copied!", fg_color="#2ebd59")
                self.after(2000, lambda: copy_btn.configure(text="Copy", fg_color=orig_fg))

        copy_btn = ctk.CTkButton(output_frame, text="Copy", width=80, command=copy_password)
        copy_btn.pack(side="left")
        
        # Action Button
        def generate_now():
            length = int(self.slider_var.get())
            pool = ""
            mandatory = []
            
            if self.cb_upper.get():
                pool += string.ascii_uppercase
                mandatory.append(random.choice(string.ascii_uppercase))
            if self.cb_lower.get():
                pool += string.ascii_lowercase
                mandatory.append(random.choice(string.ascii_lowercase))
            if self.cb_num.get():
                pool += string.digits
                mandatory.append(random.choice(string.digits))
            if self.cb_sym.get():
                symbols = "!@#$%^&*()_+-=[]{}|;:,.<>?"
                pool += symbols
                mandatory.append(random.choice(symbols))
                
            if not pool:
                self.generated_pw_var.set("Select at least one set!")
                return
                
            # Fill the remaining slots
            remaining = length - len(mandatory)
            chars = [random.choice(pool) for _ in range(remaining)]
            
            # Combine and shuffle
            final_list = mandatory + chars
            random.shuffle(final_list)
            self.generated_pw_var.set("".join(final_list))

        gen_btn = ctk.CTkButton(
            self.tab_generator, 
            text="Generate Password", 
            command=generate_now,
            height=40,
            fg_color="#d4af37",
            text_color="#000",
            hover_color="#c5a028",
            font=ctk.CTkFont(weight="bold")
        )
        gen_btn.pack(pady=10)

    # --- TAB 3: TOTP 2FA AUTHENTICATOR ---
    def setup_totp_tab(self):
        ctk.CTkLabel(
            self.tab_totp, 
            text="Enter a 2FA secret key to calculate verification codes (e.g. Google/Microsoft Auth):", 
            text_color="#a0a0a5",
            font=ctk.CTkFont(size=12)
        ).pack(anchor="w", pady=(10, 10))
        
        # Secret Key Entry
        secret_frame = ctk.CTkFrame(self.tab_totp, fg_color="transparent")
        secret_frame.pack(fill="x", pady=5)
        
        self.totp_secret_var = ctk.StringVar(value="JBSWY3DPEHPK3PXP") # Standard test key
        self.secret_entry = ctk.CTkEntry(
            secret_frame, 
            textvariable=self.totp_secret_var, 
            placeholder_text="Enter Base32 secret key...", 
            font=ctk.CTkFont(size=12)
        )
        self.secret_entry.pack(side="left", fill="x", expand=True, padx=(0, 10))
        
        def generate_mock_secret():
            # A standard 16-character Base32 secret
            chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
            mock_key = "".join(random.choice(chars) for _ in range(16))
            self.totp_secret_var.set(mock_key)
            # BUG FIX: do NOT call update_totp_code() here — the loop is already
            # running via self.after(). Calling it again would spawn a duplicate
            # parallel loop, causing double-speed countdowns and visual glitches.

        mock_btn = ctk.CTkButton(secret_frame, text="New Mock Key", width=120, command=generate_mock_secret)
        mock_btn.pack(side="left")
        
        # Rolling Token Display Card
        token_card = ctk.CTkFrame(self.tab_totp, corner_radius=8, fg_color="#18191c", border_width=1, border_color="#2c2d30")
        token_card.pack(pady=25, fill="x", padx=40)
        
        self.totp_code_label = ctk.CTkLabel(
            token_card, 
            text="000 000", 
            font=ctk.CTkFont(family="Courier", size=36, weight="bold"),
            text_color="#d4af37"
        )
        self.totp_code_label.pack(pady=(15, 5))
        
        self.totp_timer_label = ctk.CTkLabel(
            token_card, 
            text="Code expires in 30s", 
            font=ctk.CTkFont(size=11),
            text_color="#8a8a8f"
        )
        self.totp_timer_label.pack(pady=(0, 10))
        
        # Rolling countdown bar
        self.totp_progress = ctk.CTkProgressBar(token_card, height=4, width=300)
        self.totp_progress.pack(pady=(0, 15))
        self.totp_progress.set(1.0)
        
        # Start the loop
        self.totp_loop_running = True
        self.update_totp_code()
        
    def update_totp_code(self):
        if not self.totp_loop_running:
            return
            
        secret = self.totp_secret_var.get()
        token = get_totp_token(secret)
        
        # Format code as "123 456" for readability
        formatted_token = f"{token[:3]} {token[3:]}"
        self.totp_code_label.configure(text=formatted_token)
        
        # Calculate time remaining
        remaining = 30 - (int(time.time()) % 30)
        self.totp_timer_label.configure(text=f"Code rotates in {remaining}s")
        self.totp_progress.set(remaining / 30.0)
        
        # Quick color shift if code is expiring (under 5 seconds)
        if remaining <= 5:
            self.totp_progress.configure(progress_color="#ff4a4a")
            self.totp_code_label.configure(text_color="#ff4a4a")
        else:
            self.totp_progress.configure(progress_color="#d4af37")
            self.totp_code_label.configure(text_color="#d4af37")

        # Schedule next update in 500ms
        self.after(500, self.update_totp_code)


if __name__ == "__main__":
    app = AuthenticatorApp()
    app.mainloop()
