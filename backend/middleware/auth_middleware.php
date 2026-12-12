
<?php

// Start a secure PHP session.
if (session_status() === PHP_SESSION_NONE) {
    session_set_cookie_params([
        "lifetime" => 0,
        "path" => "/",
        "secure" => !empty($_SERVER["HTTPS"]) &&
                    $_SERVER["HTTPS"] !== "off",
        "httponly" => true,
        "samesite" => "Lax"
    ]);

    session_start();
}

// Load the Supabase request helper.
require_once __DIR__ . "/../helpers/supabase_request.php";

// Send a JSON response.
function jsonResponse($success, $message, $data = null, $status = 200) {
    http_response_code($status);
    header("Content-Type: application/json");

    echo json_encode([
        "success" => $success,
        "message" => $message,
        "data" => $data
    ]);
    exit;
}

// Check whether the user is logged in and refresh their account data.
function requireLogin() {
    if (
        !isset($_SESSION["user"]) ||
        empty($_SESSION["user"]["id"])
    ) {
        jsonResponse(false, "Please log in first.", null, 401);
    }

    $userId = $_SESSION["user"]["id"];

    try {
        // Get the latest account information from Supabase.
        $result = supabaseRequest(
            "GET",
            "users?select=id,full_name,email,role,status,department&id=eq." .
            urlencode($userId)
        );

        $accounts = $result["data"];

        // Account no longer exists.
        if (!is_array($accounts) || count($accounts) !== 1) {
            unset($_SESSION["user"]);

            jsonResponse(
                false,
                "Your account could not be verified. Please log in again.",
                null,
                401
            );
        }

        $account = $accounts[0];

        // Account is inactive.
        if ($account["status"] !== "active") {
            unset($_SESSION["user"]);

            jsonResponse(
                false,
                "Your account is inactive. Please contact the administrator.",
                null,
                403
            );
        }

        // Refresh the session using the latest Supabase information.
        $_SESSION["user"] = [
            "id" => $account["id"],
            "full_name" => $account["full_name"],
            "email" => $account["email"],
            "role" => $account["role"],
            "department" => $account["department"]
        ];

        return $_SESSION["user"];

    } catch (Exception $e) {
        // Fail closed if Supabase cannot verify the account.
        error_log("Account verification failed: " . $e->getMessage());

        jsonResponse(
            false,
            "Unable to verify your account right now. Please try again.",
            null,
            503
        );
    }
}

// Check whether the logged-in user has an allowed role.
function requireRole($allowedRoles) {
    $user = requireLogin();

    if (!in_array($user["role"], $allowedRoles, true)) {
        jsonResponse(
            false,
            "You are not authorized to access this resource.",
            null,
            403
        );
    }

    return $user;
}
?>