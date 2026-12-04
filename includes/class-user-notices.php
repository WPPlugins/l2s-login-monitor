<?php
/**
 * E-mails to the user himself (F-22, F-23) and the public "this was not me" page (section 5,
 * screen 9).
 *
 *   - F-23: after a login from a new device, the user receives the date, device and IP address,
 *     with a "this was not me" link.
 *   - F-22: after a password reset, the user receives the same kind of e-mail.
 *   - The link opens a page on wp-login.php. After confirmation, every session of the account is
 *     closed, the current password stops working and the user chooses a new one.
 *
 * The link carries a random key, valid 7 days and usable once; only its HMAC is stored. The
 * parameter is not called "key": wp-login.php turns any request with ?key= into a password reset.
 * The page asks for a confirmation (POST): opening the link alone, for example by an e-mail
 * scanner, changes nothing.
 *
 * @package L2SLM
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class L2SLM_User_Notices {

	const ACTION   = 'l2slm_not_me';
	const META     = 'l2slm_not_me_keys';
	const KEY_LIFE = 7 * DAY_IN_SECONDS;
	const MAX_KEYS = 5;

	public static function init() {
		add_action( 'l2slm_login_scored', array( __CLASS__, 'after_login' ), 10, 3 );
		add_action( 'after_password_reset', array( __CLASS__, 'after_reset' ), 20 );
		add_action( 'login_form_' . self::ACTION, array( __CLASS__, 'page' ) );
	}

	/**
	 * F-23.
	 *
	 * @param WP_User $user     User.
	 * @param array   $risk     Result of L2SLM_Risk::score().
	 * @param array   $decision Decision of the rules engine.
	 */
	public static function after_login( $user, $risk, $decision ) {
		if ( ! $user instanceof WP_User || ! L2SLM_Settings::get( 'notify_new_device' ) ) {
			return;
		}
		if ( isset( $risk['signals']['new_device'] ) ) {
			self::send( $user, 'new_device' );
		}
	}

	/**
	 * F-22.
	 *
	 * @param WP_User $user User.
	 */
	public static function after_reset( $user ) {
		if ( $user instanceof WP_User && L2SLM_Settings::get( 'notify_password_reset' ) ) {
			self::send( $user, 'password_reset' );
		}
	}

	/**
	 * Sends the e-mail in the language of the user.
	 *
	 * @param string $kind new_device | password_reset.
	 */
	public static function send( WP_User $user, $kind ) {
		if ( ! is_email( $user->user_email ) ) {
			return false;
		}
		$url      = self::link( $user );
		$ip       = L2SLM_IP::client();
		$device   = L2SLM_Logger::device_label( L2SLM_Logger::user_agent() );
		$switched = switch_to_user_locale( $user->ID );
		$site     = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );

		if ( 'password_reset' === $kind ) {
			/* translators: %s: site name. */
			$subject = sprintf( __( '[%s] Your password was changed', 'l2s-login-monitor' ), $site );
			$intro   = __( 'The password of your account has just been changed.', 'l2s-login-monitor' );
		} else {
			/* translators: %s: site name. */
			$subject = sprintf( __( '[%s] New login to your account', 'l2s-login-monitor' ), $site );
			$intro   = __( 'Your account was just used to log in from a device we had not seen before.', 'l2s-login-monitor' );
		}

		$body = sprintf( /* translators: %s: user display name. */ __( 'Hello %s,', 'l2s-login-monitor' ), $user->display_name ) . "\n\n"
			. $intro . "\n\n"
			. sprintf( /* translators: %s: date and time. */ __( 'Date: %s', 'l2s-login-monitor' ), wp_date( 'Y-m-d H:i:s T' ) ) . "\n"
			. sprintf( /* translators: %s: device label. */ __( 'Device: %s', 'l2s-login-monitor' ), $device ) . "\n"
			. sprintf( /* translators: %s: IP address. */ __( 'IP address: %s', 'l2s-login-monitor' ), $ip ) . "\n\n"
			. __( 'If this was you, there is nothing to do.', 'l2s-login-monitor' ) . "\n\n"
			. __( 'If this was not you, open this link: every session of your account will be closed and you will choose a new password. The link is valid for 7 days.', 'l2s-login-monitor' ) . "\n"
			. $url;

		$sent = wp_mail( $user->user_email, $subject, $body );

		if ( $switched ) {
			restore_previous_locale();
		}

		L2SLM_Logger::log(
			array(
				'event_type' => L2SLM_Logger::NEW_DEVICE_MAIL,
				'result'     => $sent ? L2SLM_Logger::INFO : L2SLM_Logger::FAIL,
				'user_id'    => $user->ID,
				'details'    => $kind,
			)
		);
		return $sent;
	}

	/** Creates a one-time key and returns the link of the "this was not me" page. */
	public static function link( WP_User $user ) {
		$key  = wp_generate_password( 32, false );
		$keys = self::keys( $user->ID );
		$keys[ self::hash( $key ) ] = time() + self::KEY_LIFE;
		if ( count( $keys ) > self::MAX_KEYS ) {
			asort( $keys );
			$keys = array_slice( $keys, -self::MAX_KEYS, null, true );
		}
		update_user_meta( $user->ID, self::META, $keys );

		return add_query_arg(
			array(
				'action' => self::ACTION,
				'u'         => $user->ID,
				'l2slm_key' => $key,
			),
			site_url( 'wp-login.php', 'login' )
		);
	}

	/** Valid keys of a user, expired ones removed. */
	private static function keys( $user_id ) {
		$keys = get_user_meta( (int) $user_id, self::META, true );
		$keys = is_array( $keys ) ? $keys : array();
		$now  = time();
		foreach ( $keys as $hash => $expires ) {
			if ( (int) $expires < $now ) {
				unset( $keys[ $hash ] );
			}
		}
		return $keys;
	}

	private static function hash( $key ) {
		return hash_hmac( 'sha256', (string) $key, wp_salt( 'auth' ) );
	}

	/** @return WP_User|null The user, if the key is valid. */
	public static function check( $user_id, $key ) {
		$user = get_userdata( (int) $user_id );
		if ( ! $user || '' === (string) $key ) {
			return null;
		}
		$keys = self::keys( $user->ID );
		$hash = self::hash( $key );
		foreach ( array_keys( $keys ) as $stored ) {
			if ( hash_equals( (string) $stored, $hash ) ) {
				return $user;
			}
		}
		return null;
	}

	/** Public page, on wp-login.php?action=l2slm_not_me. */
	public static function page() {
		// phpcs:disable WordPress.Security.NonceVerification -- the secret key of the e-mail authenticates the request; the POST also carries a nonce.
		$user_id = isset( $_REQUEST['u'] ) ? absint( $_REQUEST['u'] ) : 0;
		$key     = isset( $_REQUEST['l2slm_key'] ) ? preg_replace( '/[^A-Za-z0-9]/', '', sanitize_text_field( wp_unslash( $_REQUEST['l2slm_key'] ) ) ) : '';
		$confirm = isset( $_POST['l2slm_confirm'] );
		// phpcs:enable WordPress.Security.NonceVerification

		$user  = self::check( $user_id, $key );
		$title = __( 'Secure my account', 'l2s-login-monitor' );

		if ( ! $user ) {
			login_header( $title, '<div id="login_error" class="notice notice-error"><p>' . esc_html__( 'This link is not valid or has expired. Log in and change your password, or contact the site administrator.', 'l2s-login-monitor' ) . '</p></div>' );
			login_footer();
			exit;
		}

		if ( $confirm ) {
			check_admin_referer( self::ACTION . '_' . $user->ID );
			self::secure( $user, $key );
			exit;
		}

		login_header( $title );
		?>
		<form method="post" action="<?php echo esc_url( site_url( 'wp-login.php?action=' . self::ACTION, 'login_post' ) ); ?>">
			<p><?php esc_html_e( 'You received an e-mail about a login or a password change that you did not make.', 'l2s-login-monitor' ); ?></p>
			<p><?php esc_html_e( 'After confirmation, every session of your account is closed, your current password stops working and you choose a new one.', 'l2s-login-monitor' ); ?></p>
			<input type="hidden" name="u" value="<?php echo esc_attr( (string) $user->ID ); ?>">
			<input type="hidden" name="l2slm_key" value="<?php echo esc_attr( $key ); ?>">
			<?php wp_nonce_field( self::ACTION . '_' . $user->ID ); ?>
			<p class="submit"><input type="submit" name="l2slm_confirm" class="button button-primary button-large" value="<?php esc_attr_e( 'This was not me: secure my account', 'l2s-login-monitor' ); ?>"></p>
		</form>
		<?php
		login_footer();
		exit;
	}

	/** Closes every session, replaces the password and sends the user to the "new password" form. */
	private static function secure( WP_User $user, $key ) {
		// The key is used once.
		$keys = self::keys( $user->ID );
		unset( $keys[ self::hash( $key ) ] );
		update_user_meta( $user->ID, self::META, $keys );

		$manager = WP_Session_Tokens::get_instance( $user->ID );
		$raw     = get_user_meta( $user->ID, 'session_tokens', true );
		if ( is_array( $raw ) ) {
			L2SLM_Sessions::remember_revoked( $user->ID, array_keys( $raw ) );
		}
		$manager->destroy_all();
		wp_set_password( wp_generate_password( 32, true, true ), $user->ID );

		L2SLM_Logger::log(
			array(
				'event_type' => L2SLM_Logger::NOT_ME,
				'result'     => L2SLM_Logger::BLOCKED,
				'user_id'    => $user->ID,
				'action'     => 'close_all,password_reset',
			)
		);

		$login = $user->user_login;
		$ip    = L2SLM_IP::client();
		L2SLM_Alerts::send(
			'not_me',
			static function () use ( $login, $ip ) {
				return array(
					sprintf( /* translators: %s: account. */ __( 'A user reported a login that was not theirs: %s', 'l2s-login-monitor' ), $login ),
					__( 'Every session of this account was closed and its password was replaced. The user is choosing a new password.', 'l2s-login-monitor' )
					. "\n" . L2SLM_Alerts::request_lines( $ip, $login )
					. "\n\n" . __( 'Check the log of this account for the logins of the last days.', 'l2s-login-monitor' ),
				);
			}
		);

		$reset = get_password_reset_key( $user );
		if ( is_wp_error( $reset ) ) {
			login_header( __( 'Secure my account', 'l2s-login-monitor' ), '<p class="message">' . esc_html__( 'Your sessions are closed and your password was replaced. Use "Lost your password?" to choose a new one.', 'l2s-login-monitor' ) . '</p>' );
			login_footer();
			return;
		}
		wp_safe_redirect( network_site_url( 'wp-login.php?action=rp&key=' . rawurlencode( $reset ) . '&login=' . rawurlencode( $user->user_login ), 'login' ) );
	}
}
