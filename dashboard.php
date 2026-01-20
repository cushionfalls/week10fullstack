<?php
// Part 9: Use secure session configuration
require 'session.php';
require 'db.php';

$user_email = '';

// Part 7: Handle logout
if (isset($_GET['logout'])) {
    // Unset all session variables
    $_SESSION = array();
    
    // Destroy the session
    session_destroy();
    
    // Redirect to login page
    header('Location: login.php');
    exit;
}

if (isset($_SESSION['user_id'])) {
    $user_id = $_SESSION['user_id'];
    
    // Part 4: Use prepared statement to prevent SQL injection
    $stmt = $pdo->prepare("SELECT email FROM users WHERE id = ?");
    $stmt->execute([$user_id]);
    $user = $stmt->fetch();
    
    if ($user) {
        $user_email = $user['email'];
    }
}
?>

<!DOCTYPE html>
<html>
<head>
    <title>Dashboard</title>
    <link rel="stylesheet" href="style.css">
</head>
<body>

<div class="container">
    <div class="dashboard-content">
        <h1>Welcome to my site</h1>

        <?php if ($user_email): ?>
            <!-- Part 5: Sanitize output using htmlspecialchars to prevent XSS -->
            <div class="user-info">
                <p><strong>Logged In User:</strong> <?php echo htmlspecialchars($user_email); ?></p>
            </div>
            
            <!-- Part 7: Logout button for authenticated users -->
            <a href="dashboard.php?logout=1">
                <button>Logout</button>
            </a>
        <?php else: ?>
            <p>Please login to access your account</p>
            
            <!-- Part 7: Login button for unauthenticated users -->
            <a href="login.php">
                <button>Login</button>
            </a>
        <?php endif; ?>
    </div>
</div>

</body>
</html>
