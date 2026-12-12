
<?php
require_once __DIR__ . "/../middleware/auth_middleware.php";
require_once __DIR__ . "/../helpers/supabase_request.php";

// HELPER: VALIDATE UUID
function isValidUUID($value) {
    return is_string($value) &&
        preg_match(
            '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i',
            $value
        );
}

// GET REQUESTS
if ($_SERVER["REQUEST_METHOD"] === "GET") {
    $action = $_GET["action"] ?? "";
    if ($action === "csrf") {
        if (empty($_SESSION["csrf_token"])) {
            $_SESSION["csrf_token"] = bin2hex(random_bytes(32));
        }
        jsonResponse(true, "CSRF token generated.", [
            "csrf_token" => $_SESSION["csrf_token"]
        ]);
    }

if ($action === "me") {
    $user = requireLogin();
    jsonResponse(
        true,
        "User session found.",
        $user
    );
}

if ($action === "student-profile") {
    $user = requireRole(["student"]);
    $result = supabaseRequest(
        "GET",
        "students?select=id,user_id,student_number,date_of_birth,"
        . "first_name,middle_name,last_name,gender,address,phone,"
        . "guardian_name,guardian_phone,year_level,program"
        . "&user_id=eq." . rawurlencode($user["id"])
        . "&limit=1"
    );

    $students = $result["data"];

    if (!is_array($students) || empty($students)) {
        jsonResponse(
            false,
            "Student profile not found.",
            null,
            404
        );
    }

    jsonResponse(
        true,
        "Student profile retrieved successfully.",
        $students[0]
    );
}

    jsonResponse(false, "Invalid GET action.", null, 400);
}

// POST REQUESTS
if ($_SERVER["REQUEST_METHOD"] !== "POST") {
    jsonResponse(false, "Method not allowed.", null, 405);
}

$input = json_decode(file_get_contents("php://input"), true);

if (!is_array($input)) {
    jsonResponse(false, "Invalid JSON request.", null, 400);
}

$action = $input["action"] ?? "";

// CSRF VALIDATION
$csrfToken = $_SERVER["HTTP_X_CSRF_TOKEN"] ?? "";

if (
    empty($_SESSION["csrf_token"]) ||
    !hash_equals($_SESSION["csrf_token"], $csrfToken)
) {
    jsonResponse(false, "Invalid or missing CSRF token.", null, 403);
}

try {
    // LOGIN
    if ($action === "login") {
        $loginType = trim($input["login_type"] ?? "");
        $password = $input["password"] ?? "";

        if ($password === "") {
            jsonResponse(false, "Password is required.", null, 422);
        }

        $account = null;

        if ($loginType === "student") {
            $studentNumber = trim($input["student_number"] ?? "");
            $birthday = trim($input["birthday"] ?? "");

            if ($studentNumber === "" || $birthday === "") {
                jsonResponse(false, "Student Number, Birthday, and Password are required.", null, 422);
            }

            $date = DateTime::createFromFormat("!Y-m-d", $birthday);

            if (!$date || $date->format("Y-m-d") !== $birthday) {
                jsonResponse(false, "Please enter a valid birthday.", null, 422);
            }

            $studentResult = supabaseRequest(
                "GET",
                "students?select=user_id"
                . "&student_number=eq." . rawurlencode($studentNumber)
                . "&date_of_birth=eq." . rawurlencode($birthday)
                . "&limit=1"
            );

            $students = $studentResult["data"];

            if (
                !is_array($students) ||
                empty($students) ||
                empty($students[0]["user_id"])
            ) {
                jsonResponse(false, "Invalid Student Number, Birthday, or Password.", null, 401);
            }

            $userResult = supabaseRequest(
                "GET",
                "users?select=id,full_name,email,password_hash,role,status,department"
                . "&id=eq." . rawurlencode($students[0]["user_id"])
                . "&limit=1"
            );

            $users = $userResult["data"];

            if (!is_array($users) || empty($users)) {
                jsonResponse(false, "Invalid Student Number, Birthday, or Password.", null, 401);
            }

            $account = $users[0];

            if ($account["role"] !== "student") {
                jsonResponse(false, "Invalid login method.", null, 403);
            }
        }

        elseif ($loginType === "faculty") {
            $email = trim($input["email"] ?? "");
            if ($email === "") {
                jsonResponse(false, "Email and Password are required.", null, 422);
            }
            if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
                jsonResponse(false, "Please enter a valid email address.", null, 422);
            }
            $result = supabaseRequest(
                "GET",
                "users?select=id,full_name,email,password_hash,role,status,department"
                . "&email=eq." . rawurlencode($email)
                . "&limit=1"
            );

            $users = $result["data"];
            if (!is_array($users) || empty($users)) {
                jsonResponse(false, "Invalid email or password.", null, 401);
            }
            $account = $users[0];
            if (!in_array($account["role"], ["super_admin", "admin", "teacher"], true)) {
                jsonResponse(false, "Invalid login method.", null, 403);
            }
        }

        else {
            jsonResponse(false, "Please select a valid login method.", null, 422);
        }

        if (!password_verify($password, $account["password_hash"])) {
            jsonResponse(
                false,
                ($loginType === "student")
                    ? "Invalid Student Number, Birthday, or Password."
                    : "Invalid email or password.",
                null,
                401
            );
        }

        if ($account["status"] !== "active") {
            jsonResponse(false, "Your account is inactive. Please contact the Super Administrator.", null, 403);
        }

        session_regenerate_id(true);

        $_SESSION["user"] = [
            "id" => $account["id"],
            "full_name" => $account["full_name"],
            "email" => $account["email"],
            "role" => $account["role"],
            "department" => $account["department"]
        ];

        $_SESSION["csrf_token"] = bin2hex(random_bytes(32));

        jsonResponse(true, "Login successful.", [
            "user" => $_SESSION["user"],
            "csrf_token" => $_SESSION["csrf_token"]
        ]);
    }

    // GET ACTIVE FACULTY ACCOUNTS
    // SUPER ADMIN ONLY
    if ($action === "get-faculty") {

        requireRole(["super_admin"]);

        $result = supabaseRequest(
            "GET",
            "users?select=id,full_name,email,department,role,status"
            . "&role=eq.teacher"
            . "&status=eq.active"
            . "&order=full_name.asc"
        );

        jsonResponse(true, "Faculty accounts retrieved successfully.", $result["data"]);
    }

    // PROMOTE FACULTY TO ADMIN
    // SUPER ADMIN ONLY
    if ($action === "promote-faculty") {
        requireRole(["super_admin"]);
        $userId = trim($input["user_id"] ?? "");

        if (!isValidUUID($userId)) {
            jsonResponse(false, "Invalid Faculty account ID.", null, 422);
        }

        $result = supabaseRequest(
            "GET",
            "users?select=id,full_name,email,role,status,department&id=eq."
            . rawurlencode($userId) . "&limit=1"
        );

        $accounts = $result["data"];

        if (!is_array($accounts) || empty($accounts)) {
            jsonResponse(false, "Faculty account not found.", null, 404);
        }

        $faculty = $accounts[0];

        if ($faculty["role"] !== "teacher") {
            jsonResponse(false, "Only Faculty accounts can be promoted.", null, 403);
        }

        if ($faculty["status"] !== "active") {
            jsonResponse(false, "Only active Faculty accounts can be promoted.", null, 403);
        }

        supabaseRequest(
            "PATCH",
            "users?id=eq." . rawurlencode($userId),
            [
                "role" => "admin",
                "updated_at" => date("c")
            ]
        );

        jsonResponse(true, "Faculty member successfully promoted to Admin.", [
            "id" => $faculty["id"],
            "full_name" => $faculty["full_name"],
            "email" => $faculty["email"],
            "role" => "admin",
            "status" => "active",
            "department" => $faculty["department"]
        ]);
    }

    // GET ACTIVE ADMIN ACCOUNTS
    // SUPER ADMIN ONLY
    if ($action === "get-admins") {
        requireRole(["super_admin"]);
        $result = supabaseRequest(
            "GET",
            "users?select=id,full_name,email,department,role,status"
            . "&role=eq.admin"
            . "&status=eq.active"
            . "&order=full_name.asc"
        );
        jsonResponse(true, "Admin accounts retrieved successfully.", $result["data"]);
    }

    // DEMOTE ADMIN TO FACULTY
    // SUPER ADMIN ONLY
    if ($action === "demote-admin") {
        requireRole(["super_admin"]);
        $userId = trim($input["user_id"] ?? "");
        if (!isValidUUID($userId)) {
            jsonResponse(false, "Invalid Admin account ID.", null, 422);
        }
        $result = supabaseRequest(
            "GET",
            "users?select=id,full_name,email,role,status,department&id=eq."
            . rawurlencode($userId) . "&limit=1"
        );

        $accounts = $result["data"];
        if (!is_array($accounts) || empty($accounts)) {
            jsonResponse(false, "Admin account not found.", null, 404);
        }

        $admin = $accounts[0];
        if ($admin["role"] !== "admin") {
            jsonResponse(false, "Only Admin accounts can be demoted.", null, 403);
        }

        if ($admin["status"] !== "active") {
            jsonResponse(false, "Only active Admin accounts can be demoted.", null, 403);
        }

        supabaseRequest(
            "PATCH",
            "users?id=eq." . rawurlencode($userId),
            [
                "role" => "teacher",
                "updated_at" => date("c")
            ]
        );

        jsonResponse(true, "Admin successfully demoted to Faculty.", [
            "id" => $admin["id"],
            "full_name" => $admin["full_name"],
            "email" => $admin["email"],
            "role" => "teacher",
            "status" => "active",
            "department" => $admin["department"]
        ]);
    }

    // GET STUDENT ACCOUNTS
    // SUPER ADMIN ONLY
    if ($action === "get-students") {
        requireRole(["super_admin"]);
        $result = supabaseRequest(
            "GET",
            "students?select=id,user_id,student_number,date_of_birth,"
            . "first_name,middle_name,last_name,gender,address,phone,"
            . "guardian_name,guardian_phone,year_level,program"
            . "&order=last_name.asc,first_name.asc"
        );

        $students = $result["data"];

        if (!is_array($students)) {
            $students = [];
        }

        foreach ($students as &$student) {
            $student["email"] = null;
            $student["status"] = null;
            if (!empty($student["user_id"])) {
                $userResult = supabaseRequest(
                    "GET",
                    "users?select=email,status&id=eq."
                    . rawurlencode($student["user_id"])
                    . "&limit=1"
                );
                $users = $userResult["data"];
                if (is_array($users) && !empty($users)) {
                    $student["email"] = $users[0]["email"];
                    $student["status"] = $users[0]["status"];
                }
            }
        }
        unset($student);
        jsonResponse(true, "Student accounts retrieved successfully.", $students);
    }

    // ASSIGN / UPDATE STUDENT INFORMATION
    // SUPER ADMIN ONLY
    if ($action === "assign-student-info") {
        requireRole(["super_admin"]);
        $studentId = trim($input["student_id"] ?? "");
        $studentNumber = trim($input["student_number"] ?? "");
        $birthday = trim($input["birthday"] ?? "");

        if (!isValidUUID($studentId)) {
            jsonResponse(false, "Invalid student record ID.", null, 422);
        }
        if ($studentNumber === "" || $birthday === "") {
            jsonResponse(false, "Student Number and Birthday are required.", null, 422);
        }
        if (strlen($studentNumber) > 100) {
            jsonResponse(false, "Student Number is too long.", null, 422);
        }
        $date = DateTime::createFromFormat("!Y-m-d", $birthday);

        if (!$date || $date->format("Y-m-d") !== $birthday) {
            jsonResponse(false, "Please enter a valid birthday.", null, 422);
        }

        // Optional student information fields.
        $optionalFields = [
            "gender",
            "address",
            "phone",
            "guardian_name",
            "guardian_phone",
            "year_level",
            "program"
        ];

        $studentData = [
            "student_number" => $studentNumber,
            "date_of_birth" => $birthday,
            "updated_at" => date("c")
        ];

        foreach ($optionalFields as $field) {
            $value = $input[$field] ?? "";
            if (!is_string($value)) {
                jsonResponse(false, "Invalid value for " . $field . ".", null, 422);
            }
            $value = trim($value);
            if ($field !== "address" && strlen($value) > 255) {
                jsonResponse(false, ucfirst(str_replace("_", " ", $field)) . " must not exceed 255 characters.", null, 422);
            }
            $studentData[$field] = ($value === "") ? null : $value;
        }

        // Verify student record exists.
        $studentResult = supabaseRequest(
            "GET",
            "students?select=id,user_id,first_name,middle_name,last_name"
            . "&id=eq." . rawurlencode($studentId)
            . "&limit=1"
        );

        $studentRecords = $studentResult["data"];

        if (!is_array($studentRecords) || empty($studentRecords)) {
            jsonResponse(false, "Student record not found.", null, 404);
        }

        $student = $studentRecords[0];

        if (empty($student["user_id"])) {
            jsonResponse(false, "This student record has no linked user account.", null, 409);
        }

        // Check whether the Student Number belongs to another student.
        $duplicateResult = supabaseRequest(
            "GET",
            "students?select=id"
            . "&student_number=eq." . rawurlencode($studentNumber)
            . "&id=neq." . rawurlencode($studentId)
            . "&limit=1"
        );

        if (!empty($duplicateResult["data"])) {
            jsonResponse(false, "This Student Number is already assigned to another student.", null, 409);
        }

        // Update student information.
        supabaseRequest(
            "PATCH",
            "students?id=eq." . rawurlencode($studentId),
            $studentData
        );

        jsonResponse(true, "Student information updated successfully.", [
            "student_id" => $studentId,
            "user_id" => $student["user_id"],
            "student_number" => $studentNumber,
            "date_of_birth" => $birthday,
            "first_name" => $student["first_name"],
            "middle_name" => $student["middle_name"],
            "last_name" => $student["last_name"],
            "gender" => $studentData["gender"],
            "address" => $studentData["address"],
            "phone" => $studentData["phone"],
            "guardian_name" => $studentData["guardian_name"],
            "guardian_phone" => $studentData["guardian_phone"],
            "year_level" => $studentData["year_level"],
            "program" => $studentData["program"]
        ]);
    }

    // CREATE USER
    if ($action === "create-user") {
        $creator = requireRole(["super_admin", "admin"]);
        $fullName = trim($input["full_name"] ?? "");
        $email = trim($input["email"] ?? "");
        $password = $input["password"] ?? "";
        $role = trim($input["role"] ?? "");
        $department = trim($input["department"] ?? "");

        if ($fullName === "" || $email === "" || $password === "" || $role === "") {
            jsonResponse(false, "Please complete all required fields.", null, 422);
        }
        if (strlen($fullName) > 255) {
            jsonResponse(false, "Full name is too long.", null, 422);
        }
        if (count(preg_split('/\s+/', trim($fullName))) < 2) {
            jsonResponse(false, "Please provide at least a first name and last name.", null, 422);
        }
        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            jsonResponse(false, "Please enter a valid email address.", null, 422);
        }
        if (strlen($password) < 8) {
            jsonResponse(false, "Password must contain at least 8 characters.", null, 422);
        }
        if (!in_array($role, ["admin", "teacher", "student"], true)) {
            jsonResponse(false, "Invalid account role.", null, 422);
        }
        if ($creator["role"] === "admin" && $role !== "student") {
            jsonResponse(false, "Admins are only allowed to create Student accounts.", null, 403);
        }
        if (
            in_array($role, ["admin", "teacher"], true) &&
            $creator["role"] !== "super_admin"
        ) {
            jsonResponse(false, "Only the Super Admin can create Faculty and Admin accounts.", null, 403);
        }
        if (
            in_array($role, ["admin", "teacher"], true) &&
            $department === ""
        ) {
            jsonResponse(false, "Department is required for this account.", null, 422);
        }
        if (strlen($department) > 150) {
            jsonResponse(false, "Department must not exceed 150 characters.", null, 422);
        }
        $existing = supabaseRequest(
            "GET",
            "users?select=id&email=eq." . rawurlencode($email) . "&limit=1"
        );
        if (!empty($existing["data"])) {
            jsonResponse(false, "An account with this email already exists.", null, 409);
        }

        $passwordHash = password_hash($password, PASSWORD_DEFAULT);
        if ($role === "student") {
            $created = supabaseRequest(
                "POST",
                "rpc/create_student_account",
                [
                    "p_full_name" => $fullName,
                    "p_email" => strtolower($email),
                    "p_password_hash" => $passwordHash,
                    "p_status" => "active"
                ]
            );
            jsonResponse(
                true,
                "Student account and linked student record created successfully. Student Number and Birthday must be assigned by the Super Admin before the student can log in.",
                $created["data"],
                201
            );
        }

        $status = ($role === "admin") ? "inactive" : "active";

        $newUser = [
            "full_name" => $fullName,
            "email" => strtolower($email),
            "password_hash" => $passwordHash,
            "role" => $role,
            "status" => $status,
            "department" => $department,
            "created_at" => date("c"),
            "updated_at" => date("c")
        ];

        $created = supabaseRequest("POST", "users", $newUser);
        jsonResponse(
            true,
            ($role === "admin")
                ? "Admin account created. Super Admin authorization is required before login."
                : "Faculty account created successfully.",
            $created["data"],
            201
        );
    }

    // AUTHORIZE NEW ADMIN ACCOUNT
    // SUPER ADMIN ONLY
    if ($action === "authorize-admin") {
        requireRole(["super_admin"]);
        $userId = trim($input["user_id"] ?? "");
        if (!isValidUUID($userId)) {
            jsonResponse(false, "Invalid account ID.", null, 422);
        }

        $result = supabaseRequest(
            "GET",
            "users?select=id,full_name,email,role,status&id=eq."
            . rawurlencode($userId) . "&limit=1"
        );

        $accounts = $result["data"];

        if (!is_array($accounts) || empty($accounts)) {
            jsonResponse(false, "Account not found.", null, 404);
        }

        $account = $accounts[0];

        if ($account["role"] !== "admin") {
            jsonResponse(false, "This account is not an Admin account.", null, 403);
        }

        if ($account["status"] !== "inactive") {
            jsonResponse(false, "This Admin account is already active.", null, 409);
        }

        supabaseRequest(
            "PATCH",
            "users?id=eq." . rawurlencode($userId),
            [
                "status" => "active",
                "updated_at" => date("c")
            ]
        );

        jsonResponse(true, "Admin account authorized successfully.", [
            "id" => $account["id"],
            "full_name" => $account["full_name"],
            "email" => $account["email"],
            "role" => "admin",
            "status" => "active"
        ]);
    }

    // LOGOUT
    if ($action === "logout") {

        $_SESSION = [];

        if (ini_get("session.use_cookies")) {
            $params = session_get_cookie_params();

            setcookie(
                session_name(),
                "",
                time() - 42000,
                $params["path"],
                $params["domain"],
                $params["secure"],
                $params["httponly"]
            );
        }

        session_destroy();
        jsonResponse(true, "Logged out successfully.");
    }
    jsonResponse(false, "Invalid POST action.", null, 400);
} 
catch (Exception $e) {
    error_log("Authentication error: " . $e->getMessage());
    jsonResponse(
        false,
        "A server error occurred. Please try again.",
        null,
        500
    );
}