-- Align default minimum password length policy to 8+ characters across existing installations
UPDATE identity_policies
SET value = '8', updated_at = NOW()
WHERE key = 'min_password_length' AND value = '10';
