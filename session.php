<?php
// Part 9: Secure Session Cookie Configuration

// Configure session cookie parameters before starting session
session_set_cookie_params([
    'httponly' => true,    // Prevent JavaScript access to session cookies
    'samesite' => 'Lax'    // Reduce risk of CSRF attacks
]);

// Start the session
session_start();
?>

