# SINTALA

An integrated academic monitoring and advising system for the Polytechnic University of the Philippines.

## What is in this project

- **Frontend:** `index.html`, `login.html`, `style.css`, `login.css`, `app.js`, `auth.js`, `data.js`, `storage.js`
- **Backend (PHP + Supabase):**
  - `config/` – Supabase connection settings
  - `helpers/supabase_request.php` – sends requests to the Supabase database
  - `middleware/auth_middleware.php` – sessions, login checks and role checks
  - `auth.php` – login, logout, account creation and account management
  - `create_first_admin.php` – one-time script that creates the first administrator

## Setting up on a new computer

1. Download the project:
   ```
   git clone https://github.com/YOUR-USERNAME/sintala.git
   ```
2. In the `config` folder, copy `supabase.example.php` and name the copy `supabase.php`.
3. Open `supabase.php` and put in the real Supabase URL and secret key.
   Ask the project lead for these. **Never upload `supabase.php` to GitHub.**
4. Run the project on a PHP server (for example, XAMPP).

## Creating the first administrator

Edit the name, email and password at the top of `create_first_admin.php`, then run it from the command line:

```
php create_first_admin.php
```

It does not run in a browser. After it runs, put the placeholder password back before you save your changes to GitHub.
