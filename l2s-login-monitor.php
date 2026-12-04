<?php
/**
 * Plugin Name:       L2S Login Monitor
 * Plugin URI:        https://www.L2S.io/en/l2s-login-monitor
 * Description:       See, log and block suspicious logins: login log, brute-force protection, risk score and session protection. Works with L2S Login OTP 2FA.
 * Version:           1.0.0
 * Requires at least: 6.2
 * Requires PHP:      7.4
 * Author:            L2S.io
 * Author URI:        https://www.l2s.io
 * License:           GPLv2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       l2s-login-monitor
 * Domain Path:       /languages
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'L2SLM_VERSION', '1.0.0' );
define( 'L2SLM_DB_VERSION', 2 );
define( 'L2SLM_FILE', __FILE__ );
define( 'L2SLM_PATH', plugin_dir_path( __FILE__ ) );
define( 'L2SLM_URL', plugin_dir_url( __FILE__ ) );

/*
 * Kill switch: define( 'L2SLM_DISABLE', true ); in wp-config.php turns every
 * protection off (no blocking, no logging) so an administrator can never be locked out.
 */
if ( defined( 'L2SLM_DISABLE' ) && L2SLM_DISABLE ) {
	return;
}

$l2slm_files = array(
	'includes/class-settings.php',
	'includes/class-i18n.php',
	'includes/class-ip.php',
	'includes/class-geo.php',
	'includes/class-logger.php',
	'includes/class-risk.php',
	'includes/class-detector.php',
	'includes/class-blocker.php',
	'includes/class-rules.php',
	'includes/class-alerts.php',
	'includes/class-collector.php',
	'includes/class-sessions.php',
	'includes/class-session-guard.php',
	'includes/class-user-notices.php',
	'includes/class-redirect-guard.php',
	'includes/class-hardening.php',
	'includes/class-privacy.php',
	'includes/class-otp2fa-bridge.php',
	'includes/class-plugin.php',
);
foreach ( $l2slm_files as $l2slm_file ) {
	require_once L2SLM_PATH . $l2slm_file;
}
unset( $l2slm_files, $l2slm_file );

register_activation_hook( __FILE__, array( 'L2SLM_Plugin', 'activate' ) );
register_deactivation_hook( __FILE__, array( 'L2SLM_Plugin', 'deactivate' ) );

add_action( 'plugins_loaded', array( 'L2SLM_Plugin', 'boot' ) );

if ( defined( 'WP_CLI' ) && WP_CLI ) {
	require_once L2SLM_PATH . 'includes/cli.php';
}
