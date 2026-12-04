<?php
/**
 * Setup assistant (section 5, screen 10): four steps on one page.
 *   1. Mode: observation (recommended to start) or blocking.
 *   2. Alert e-mail.
 *   3. Trusted IP addresses (the current address is proposed).
 *   4. Activation: the settings are saved and the assistant is marked as done.
 * It can be opened again at any time from the menu.
 *
 * @package L2SLM
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class L2SLM_Admin_Setup {

	const PAGE   = 'l2s-login-monitor-setup';
	const ACTION = 'l2slm_setup';

	public static function init() {
		add_action( 'admin_post_' . self::ACTION, array( __CLASS__, 'save' ) );
	}

	public static function url() {
		return admin_url( 'admin.php?page=' . self::PAGE );
	}

	public static function page() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'l2s-login-monitor' ), 403 );
		}
		$s     = L2SLM_Settings::all();
		$ip    = L2SLM_IP::client();
		$white = (array) $s['whitelist'];
		$known = in_array( $ip, $white, true );
		?>
		<div class="wrap l2s-login-monitor l2slm-setup">
			<h1><?php esc_html_e( 'L2S Login Monitor setup assistant', 'l2s-login-monitor' ); ?></h1>
			<p><?php esc_html_e( 'Four steps to start safely. You can change everything later in the settings.', 'l2s-login-monitor' ); ?></p>

			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="<?php echo esc_attr( self::ACTION ); ?>">
				<?php wp_nonce_field( self::ACTION ); ?>

				<div class="l2slm-panel">
					<h2><?php esc_html_e( '1. Mode', 'l2s-login-monitor' ); ?></h2>
					<p>
						<label><input type="radio" name="mode" value="observe" <?php checked( $s['mode'], 'observe' ); ?>> <strong><?php esc_html_e( 'Observation (recommended to start)', 'l2s-login-monitor' ); ?></strong></label><br>
						<span class="description"><?php esc_html_e( 'Every login is logged and attacks are reported, but nothing is blocked. Keep it a few days and check the log for false alarms.', 'l2s-login-monitor' ); ?></span>
					</p>
					<p>
						<label><input type="radio" name="mode" value="block" <?php checked( $s['mode'], 'block' ); ?>> <strong><?php esc_html_e( 'Blocking', 'l2s-login-monitor' ); ?></strong></label><br>
						<span class="description"><?php esc_html_e( 'The limits are applied: attacking addresses are blocked and stolen sessions are closed.', 'l2s-login-monitor' ); ?></span>
					</p>
				</div>

				<div class="l2slm-panel">
					<h2><?php esc_html_e( '2. Alert e-mail', 'l2s-login-monitor' ); ?></h2>
					<p>
						<input type="email" class="regular-text" name="alert_email" value="<?php echo esc_attr( L2SLM_Settings::alert_email() ); ?>">
					</p>
					<p class="description"><?php esc_html_e( 'Attacks, suspicious logins, new administrators and the deactivation of the plugin are reported to this address.', 'l2s-login-monitor' ); ?></p>
				</div>

				<div class="l2slm-panel">
					<h2><?php esc_html_e( '3. Trusted IP addresses', 'l2s-login-monitor' ); ?></h2>
					<p>
						<label><input type="checkbox" name="trust_current" value="1" <?php checked( true ); ?>>
						<?php
						/* translators: %s: current IP address. */
						echo esc_html( sprintf( __( 'Never block my current address: %s', 'l2s-login-monitor' ), $ip ) );
						?>
						</label>
					</p>
					<p class="description"><?php esc_html_e( 'If your address changes often (mobile connection), keep the emergency solution in mind: define( \'L2SLM_DISABLE\', true ); in wp-config.php.', 'l2s-login-monitor' ); ?></p>
					<p>
						<label for="l2slm-setup-white"><?php esc_html_e( 'Other trusted addresses (office, VPN), one IP or CIDR range per line:', 'l2s-login-monitor' ); ?></label><br>
						<textarea id="l2slm-setup-white" name="whitelist" rows="3" class="large-text code"><?php echo esc_textarea( implode( "\n", array_diff( $white, array( $ip ) ) ) ); ?></textarea>
					</p>
					<?php if ( $known ) : ?>
						<p class="description"><?php esc_html_e( 'Your current address is already on the whitelist.', 'l2s-login-monitor' ); ?></p>
					<?php endif; ?>
				</div>

				<div class="l2slm-panel">
					<h2><?php esc_html_e( '4. Activation', 'l2s-login-monitor' ); ?></h2>
					<p><?php esc_html_e( 'Also on by default: same error message for every failed login, ?author=N scanning blocked, REST user list hidden, XML-RPC multiple calls blocked, safe redirects, session protection and e-mails to users about new devices.', 'l2s-login-monitor' ); ?></p>
					<?php submit_button( __( 'Activate the protection', 'l2s-login-monitor' ), 'primary large', 'submit', false ); ?>
				</div>
			</form>
		</div>
		<?php
	}

	public static function save() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'l2s-login-monitor' ), 403 );
		}
		check_admin_referer( self::ACTION );

		$s          = L2SLM_Settings::all();
		$s['mode']  = ( isset( $_POST['mode'] ) && 'block' === sanitize_key( wp_unslash( $_POST['mode'] ) ) ) ? 'block' : 'observe';
		$email      = isset( $_POST['alert_email'] ) ? sanitize_email( wp_unslash( $_POST['alert_email'] ) ) : '';
		$s['alert_email'] = ( $email === get_option( 'admin_email' ) ) ? '' : $email;

		$white = isset( $_POST['whitelist'] ) ? L2SLM_IP::clean_list( sanitize_textarea_field( wp_unslash( $_POST['whitelist'] ) ) ) : array();
		$ip    = L2SLM_IP::client();
		if ( ! empty( $_POST['trust_current'] ) && '0.0.0.0' !== $ip ) {
			$white[] = $ip;
		}
		$s['whitelist']  = array_values( array_unique( $white ) );
		$s['setup_done'] = 1;

		// Goes through L2SLM_Settings::sanitize() like the settings screen (logged, F-33).
		update_option( L2SLM_Settings::OPTION, $s );
		L2SLM_Settings::flush_cache();

		wp_safe_redirect( admin_url( 'admin.php?page=' . L2SLM_Admin::SLUG . '&l2slm_msg=setup_done' ) );
		exit;
	}
}
