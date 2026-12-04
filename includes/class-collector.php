<?php
/**
 * Collector (section 6): listens to every login entry point, builds the context, asks the
 * detector and the rules engine, applies the decision and writes the log.
 *
 * @package L2SLM
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class L2SLM_Collector {

	/** @var array|null Block found during authenticate, logged by wp_login_failed. */
	private static $block = null;

	/** @var bool One failure is counted once per request (XML-RPC fires two hooks). */
	private static $failure_done = false;

	/** @var string Session token captured when the cookie is set. */
	private static $session_token = '';

	/** @var string Authentication method of the current login. */
	private static $method = 'password';

	const RESET_LIMIT = 5; // Password reset requests per IP and per hour (F-22).

	public static function init() {
		add_filter( 'authenticate', array( __CLASS__, 'authenticate' ), 99, 3 );
		add_action( 'wp_login_failed', array( __CLASS__, 'login_failed' ), 10, 2 );
		add_action( 'set_logged_in_cookie', array( __CLASS__, 'capture_token' ), 10, 6 );
		add_action( 'wp_login', array( __CLASS__, 'login_success' ), 10, 2 );
		add_action( 'wp_logout', array( __CLASS__, 'logout' ) );

		// Application passwords (REST and XML-RPC).
		add_action( 'application_password_did_authenticate', array( __CLASS__, 'app_password_ok' ), 10, 2 );
		add_action( 'application_password_failed_authentication', array( __CLASS__, 'app_password_failed' ) );

		// Invalid cookies.
		add_action( 'auth_cookie_bad_hash', array( __CLASS__, 'cookie_bad' ) );
		add_action( 'auth_cookie_bad_session_token', array( __CLASS__, 'cookie_bad' ) );
		add_action( 'auth_cookie_bad_username', array( __CLASS__, 'cookie_bad' ) );

		// Passwords (F-22).
		add_action( 'lostpassword_post', array( __CLASS__, 'limit_reset_requests' ), 10, 2 );
		add_action( 'retrieve_password', array( __CLASS__, 'reset_requested' ) );
		add_action( 'after_password_reset', array( __CLASS__, 'reset_done' ) );

		// Accounts (F-30).
		add_action( 'user_register', array( __CLASS__, 'user_registered' ) );
		add_action( 'set_user_role', array( __CLASS__, 'role_changed' ), 10, 3 );
	}

	/**
	 * Late in authenticate: enforces active blocks and makes "unknown account" and
	 * "wrong password" errors identical (F-03). Runs after the core checks (priority 20),
	 * because an earlier error would be overwritten by them.
	 *
	 * @param WP_User|WP_Error|null $user     Result so far.
	 * @param string                $username Login typed.
	 */
	public static function authenticate( $user, $username, $password ) {
		if ( '' === (string) $username ) {
			return $user;
		}
		$ip    = L2SLM_IP::client();
		$block = L2SLM_Blocker::find_block( $ip, $username );

		if ( $block ) {
			self::$block = $block;
			$ref         = self::reference( $block );
			return new WP_Error(
				'l2slm_blocked',
				sprintf(
					/* translators: %s: incident reference to give to the site administrator. */
					__( '<strong>Error:</strong> Access is temporarily blocked after too many attempts. If this is a mistake, contact the site administrator with this reference: %s', 'l2s-login-monitor' ),
					esc_html( $ref )
				)
			);
		}

		if ( is_wp_error( $user ) && L2SLM_Settings::get( 'generic_login_errors' ) ) {
			$generic = array( 'invalid_username', 'invalid_email', 'incorrect_password' );
			$code    = $user->get_error_code();
			if ( in_array( $code, $generic, true ) ) {
				// Same message for every case; the code is kept for the log.
				return new WP_Error(
					$code,
					sprintf(
						'%s <a href="%s">%s</a>',
						__( '<strong>Error:</strong> The username, e-mail address or password is incorrect.', 'l2s-login-monitor' ),
						esc_url( wp_lostpassword_url() ),
						__( 'Lost your password?', 'l2s-login-monitor' )
					)
				);
			}
		}
		return $user;
	}

	/**
	 * @param string        $username Login typed.
	 * @param WP_Error|null $error    Reason (WordPress 5.4+).
	 */
	public static function login_failed( $username, $error = null ) {
		$code = is_wp_error( $error ) ? $error->get_error_code() : '';
		self::failure( (string) $username, $code, self::method_for_request() );
	}

	/** Shared failure path for every entry point. */
	private static function failure( $login, $code, $method ) {
		if ( self::$failure_done ) {
			return;
		}
		self::$failure_done = true;

		$ip   = L2SLM_IP::client();
		$user = self::find_user( $login );

		if ( self::$block ) {
			L2SLM_Logger::log(
				array(
					'event_type'    => L2SLM_Logger::LOGIN_BLOCKED,
					'result'        => L2SLM_Logger::BLOCKED,
					'user_id'       => $user ? $user->ID : 0,
					'login_entered' => $login,
					'auth_method'   => $method,
					'rule_id'       => 'block_' . self::$block['type'],
					'action'        => 'refused',
					'details'       => 'ref ' . self::reference( self::$block ),
				)
			);
			return;
		}

		if ( '' === $code ) {
			$code = $user ? 'incorrect_password' : 'invalid_username';
		}

		$decision = array(
			'rule'    => '',
			'actions' => array(),
		);
		if ( ! L2SLM_IP::is_whitelisted( $ip ) ) {
			$counts   = L2SLM_Detector::record_failure( $ip, $user ? $user->user_login : $login );
			$decision = L2SLM_Rules::after_failure( L2SLM_Detector::limits_reached( $counts ) );
		}

		L2SLM_Logger::log(
			array(
				'event_type'    => L2SLM_Logger::LOGIN_FAILED,
				'result'        => L2SLM_Logger::FAIL,
				'user_id'       => $user ? $user->ID : 0,
				'login_entered' => $login,
				'auth_method'   => $method,
				'rule_id'       => $decision['rule'],
				'action'        => implode( ',', $decision['actions'] ),
				'details'       => $code,
			)
		);

		self::apply_failure_actions( $decision, $ip, $user ? $user->user_login : $login );
	}

	private static function apply_failure_actions( array $decision, $ip, $login ) {
		foreach ( $decision['actions'] as $action ) {
			if ( 'block_ip' === $action ) {
				$id = L2SLM_Blocker::add( L2SLM_Blocker::TYPE_IP, $ip, $decision['rule'] );
				self::log_block( $id, $ip, '' );
			} elseif ( 'block_ip_user' === $action ) {
				$id = L2SLM_Blocker::add( L2SLM_Blocker::TYPE_IP_USER, L2SLM_Blocker::pair_value( $ip, $login ), $decision['rule'] );
				self::log_block( $id, $ip, $login );
			} elseif ( 'alert' === $action && L2SLM_Settings::get( 'alert_on_block' ) ) {
				$observe = ! L2SLM_Settings::is_blocking();
				$rule    = $decision['rule'];
				L2SLM_Alerts::send(
					'attack',
					static function () use ( $observe, $rule, $ip, $login ) {
						return array(
							$observe ? __( 'Attack detected (observation mode, nothing blocked)', 'l2s-login-monitor' ) : __( 'Attack detected and blocked', 'l2s-login-monitor' ),
							sprintf(
								/* translators: %s: name of the rule. */
								__( 'Rule reached: %s', 'l2s-login-monitor' ),
								$rule
							) . "\n" . L2SLM_Alerts::request_lines( $ip, $login ),
						);
					},
					$rule . '|' . $ip
				);
			}
		}
	}

	private static function log_block( $id, $ip, $login ) {
		L2SLM_Logger::log(
			array(
				'event_type'    => L2SLM_Logger::BLOCK_ADDED,
				'result'        => L2SLM_Logger::INFO,
				'ip'            => $ip,
				'login_entered' => $login,
				'user_id'       => ( '' !== $login && self::find_user( $login ) ) ? self::find_user( $login )->ID : 0,
				'action'        => '' === $login ? 'block_ip' : 'block_ip_user',
				'details'       => 'ref ' . self::reference( array( 'id' => $id ) ),
			)
		);
	}

	public static function capture_token( $cookie, $expire, $expiration, $user_id, $scheme, $token = '' ) {
		self::$session_token = (string) $token;
	}

	/**
	 * Successful login. With L2S Login OTP 2FA, wp_login fires after the OTP step: this is the
	 * real end of the login.
	 */
	public static function login_success( $login, $user ) {
		if ( ! $user instanceof WP_User ) {
			return;
		}
		$ip      = L2SLM_IP::client();
		$signals = L2SLM_Detector::login_signals( $user, $ip );
		$risk    = L2SLM_Risk::score( $signals, L2SLM_Risk::is_elevated( $user ) );
		$geo     = L2SLM_Geo::lookup( $ip );

		$decision = L2SLM_Rules::after_success( $risk, $user );

		L2SLM_Logger::log(
			array(
				'event_type'    => L2SLM_Logger::LOGIN_SUCCESS,
				'result'        => L2SLM_Logger::OK,
				'user_id'       => $user->ID,
				'login_entered' => $login,
				'auth_method'   => apply_filters( 'l2slm_auth_method', self::$method, $user ),
				'risk_score'    => $risk['score'],
				'signals'       => $risk['signals'],
				'rule_id'       => $decision['rule'],
				'action'        => implode( ',', $decision['actions'] ),
				'session_token' => self::$session_token,
			)
		);

		if ( in_array( 'alert', $decision['actions'], true ) && L2SLM_Settings::get( 'alert_on_suspect' ) ) {
			L2SLM_Alerts::send(
				'suspicious_login',
				static function () use ( $user, $risk, $ip ) {
					return array(
						sprintf(
							/* translators: 1: account, 2: score. */
							__( 'Suspicious login: %1$s (score %2$d)', 'l2s-login-monitor' ),
							$user->user_login,
							$risk['score']
						),
						__( 'Signals:', 'l2s-login-monitor' ) . ' ' . implode( ', ', array_keys( $risk['signals'] ) ) . "\n" . L2SLM_Alerts::request_lines( $ip, $user->user_login ),
					);
				},
				'login|' . $user->ID . '|' . $ip
			);
		}

		/**
		 * After a successful login has been scored (bridge, Pro).
		 */
		do_action( 'l2slm_login_scored', $user, $risk, $decision );

		L2SLM_Detector::remember_device( $user->ID, $geo['country'] );
		L2SLM_Detector::reset_pair( $ip, $user->user_login );
	}

	public static function logout( $user_id = 0 ) {
		L2SLM_Logger::log(
			array(
				'event_type' => L2SLM_Logger::LOGOUT,
				'result'     => L2SLM_Logger::INFO,
				'user_id'    => (int) $user_id,
			)
		);
	}

	public static function app_password_ok( $user, $item = array() ) {
		self::$method = 'app_password';
		L2SLM_Logger::log(
			array(
				'event_type'  => L2SLM_Logger::APP_PASSWORD_OK,
				'result'      => L2SLM_Logger::OK,
				'user_id'     => $user instanceof WP_User ? $user->ID : 0,
				'auth_method' => 'app_password',
				'details'     => isset( $item['name'] ) ? substr( sanitize_text_field( $item['name'] ), 0, 60 ) : '',
			)
		);
	}

	public static function app_password_failed( $error ) {
		$login = isset( $_SERVER['PHP_AUTH_USER'] ) ? sanitize_user( wp_unslash( $_SERVER['PHP_AUTH_USER'] ) ) : '';
		self::failure( $login, is_wp_error( $error ) ? $error->get_error_code() : 'app_password', 'app_password' );
	}

	public static function cookie_bad( $cookie_elements ) {
		static $done = false;
		if ( $done ) {
			return;
		}
		$done  = true;
		$login = is_array( $cookie_elements ) && isset( $cookie_elements['username'] ) ? (string) $cookie_elements['username'] : '';
		$user  = self::find_user( $login );

		// A cookie of a session that was closed on purpose: not an attack, say what it is.
		if ( $user && 'auth_cookie_bad_session_token' === current_action() && ! empty( $cookie_elements['token'] ) && L2SLM_Sessions::was_revoked( $user->ID, $cookie_elements['token'] ) ) {
			L2SLM_Logger::log(
				array(
					'event_type'  => L2SLM_Logger::SESSION_REUSED,
					'result'      => L2SLM_Logger::BLOCKED,
					'user_id'     => $user->ID,
					'auth_method' => 'cookie',
				)
			);
			return;
		}

		L2SLM_Logger::log(
			array(
				'event_type'    => L2SLM_Logger::COOKIE_BAD,
				'result'        => L2SLM_Logger::FAIL,
				'user_id'       => $user ? $user->ID : 0,
				'login_entered' => $login,
				'auth_method'   => 'cookie',
				'details'       => current_action(),
			)
		);
	}

	/**
	 * F-22: limits password reset requests per IP. The error message does not say whether
	 * the account exists.
	 */
	public static function limit_reset_requests( $errors, $user_data = false ) {
		$ip = L2SLM_IP::client();
		self::check_reset_host( $errors, $user_data );
		if ( L2SLM_IP::is_whitelisted( $ip ) ) {
			return;
		}
		$key   = 'l2slm_reset_' . md5( $ip );
		$count = (int) get_transient( $key ) + 1;
		set_transient( $key, $count, HOUR_IN_SECONDS );

		if ( $count > self::RESET_LIMIT ) {
			L2SLM_Logger::log(
				array(
					'event_type' => L2SLM_Logger::RESET_REQUESTED,
					'result'     => L2SLM_Settings::is_blocking() ? L2SLM_Logger::BLOCKED : L2SLM_Logger::INFO,
					'user_id'    => $user_data instanceof WP_User ? $user_data->ID : 0,
					'rule_id'    => 'limit_reset',
					'action'     => L2SLM_Settings::is_blocking() ? 'refused' : 'observe_refused',
				)
			);
			if ( L2SLM_Settings::is_blocking() && $errors instanceof WP_Error ) {
				$errors->add( 'l2slm_reset_limit', __( '<strong>Error:</strong> Too many password reset requests. Please try again later.', 'l2s-login-monitor' ) );
			}
		}
	}

	/**
	 * F-22: a reset request sent with a Host header that is not the site (Host header
	 * poisoning, used to turn the reset e-mail into a phishing link) is logged, and refused in
	 * blocking mode. WordPress builds the link from the site URL, this is a second barrier.
	 */
	private static function check_reset_host( $errors, $user_data ) {
		if ( ! isset( $_SERVER['HTTP_HOST'] ) ) {
			return;
		}
		$host = self::bare_host( sanitize_text_field( wp_unslash( $_SERVER['HTTP_HOST'] ) ) );
		if ( '' === $host ) {
			return;
		}
		$allowed = array();
		foreach ( array( home_url(), site_url(), network_site_url() ) as $url ) {
			$allowed[] = self::bare_host( (string) wp_parse_url( $url, PHP_URL_HOST ) );
		}
		if ( in_array( $host, $allowed, true ) ) {
			return;
		}
		$blocking = L2SLM_Settings::is_blocking();
		L2SLM_Logger::log(
			array(
				'event_type' => L2SLM_Logger::HOST_MISMATCH,
				'result'     => $blocking ? L2SLM_Logger::BLOCKED : L2SLM_Logger::INFO,
				'user_id'    => $user_data instanceof WP_User ? $user_data->ID : 0,
				'rule_id'    => 'reset_host',
				'action'     => $blocking ? 'refused' : 'observe_refused',
				'details'    => substr( $host, 0, 100 ),
			)
		);
		if ( $blocking && $errors instanceof WP_Error ) {
			$errors->add( 'l2slm_reset_host', __( '<strong>Error:</strong> This request cannot be processed. Please open the login page from the address of the site.', 'l2s-login-monitor' ) );
		}
	}

	/** Lower case, without port and without a leading "www.". */
	private static function bare_host( $host ) {
		$host = strtolower( trim( (string) $host ) );
		$host = preg_replace( '/:\d+$/', '', $host );
		return preg_replace( '/^www\./', '', $host );
	}

	public static function reset_requested( $user_login ) {
		$user = self::find_user( $user_login );
		L2SLM_Logger::log(
			array(
				'event_type'    => L2SLM_Logger::RESET_REQUESTED,
				'result'        => L2SLM_Logger::INFO,
				'user_id'       => $user ? $user->ID : 0,
				'login_entered' => $user_login,
			)
		);
	}

	public static function reset_done( $user ) {
		L2SLM_Logger::log(
			array(
				'event_type' => L2SLM_Logger::RESET_DONE,
				'result'     => L2SLM_Logger::OK,
				'user_id'    => $user instanceof WP_User ? $user->ID : 0,
			)
		);
	}

	public static function user_registered( $user_id ) {
		$user = get_userdata( $user_id );
		L2SLM_Logger::log(
			array(
				'event_type' => L2SLM_Logger::USER_REGISTERED,
				'result'     => L2SLM_Logger::INFO,
				'user_id'    => (int) $user_id,
				'details'    => $user ? implode( ',', $user->roles ) : '',
			)
		);
		if ( $user && in_array( 'administrator', (array) $user->roles, true ) ) {
			self::alert_new_admin( $user, 'created' );
		}
	}

	public static function role_changed( $user_id, $role, $old_roles = array() ) {
		L2SLM_Logger::log(
			array(
				'event_type' => L2SLM_Logger::ROLE_CHANGED,
				'result'     => L2SLM_Logger::INFO,
				'user_id'    => (int) $user_id,
				'details'    => implode( ',', (array) $old_roles ) . ' -> ' . $role,
			)
		);
		// A new account gets its role before user_register: that case is alerted by user_registered().
		if ( 'administrator' === $role && ! empty( $old_roles ) && ! in_array( 'administrator', (array) $old_roles, true ) ) {
			$user = get_userdata( $user_id );
			if ( $user ) {
				self::alert_new_admin( $user, 'promoted' );
			}
		}
	}

	/** F-30. */
	private static function alert_new_admin( WP_User $user, $how ) {
		if ( ! L2SLM_Settings::get( 'alert_on_new_admin' ) ) {
			return;
		}
		$by = wp_get_current_user();
		L2SLM_Alerts::send(
			'new_admin',
			static function () use ( $user, $how, $by ) {
				return array(
					'created' === $how
						? sprintf( /* translators: %s: account. */ __( 'New administrator created: %s', 'l2s-login-monitor' ), $user->user_login )
						: sprintf( /* translators: %s: account. */ __( 'Account promoted to administrator: %s', 'l2s-login-monitor' ), $user->user_login ),
					sprintf(
						/* translators: %s: account that made the change, or "nobody". */
						__( 'Change made by: %s', 'l2s-login-monitor' ),
						$by->exists() ? $by->user_login : __( 'no logged-in user', 'l2s-login-monitor' )
					) . "\n" . L2SLM_Alerts::request_lines( L2SLM_IP::client() ) . "\n\n" . __( 'If you did not expect this change, check this account now.', 'l2s-login-monitor' ),
				);
			}
		);
	}

	private static function find_user( $login ) {
		$login = (string) $login;
		if ( '' === $login ) {
			return null;
		}
		$user = get_user_by( 'login', $login );
		if ( ! $user && is_email( $login ) ) {
			$user = get_user_by( 'email', $login );
		}
		return $user ? $user : null;
	}

	private static function method_for_request() {
		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
			return 'xmlrpc';
		}
		return 'password';
	}

	/** Short reference shown to a blocked visitor and in the log (support, section 2). */
	public static function reference( array $block ) {
		$id = isset( $block['id'] ) ? (int) $block['id'] : 0;
		if ( 0 === $id ) {
			return 'BL-' . strtoupper( substr( hash( 'sha256', wp_salt( 'nonce' ) . L2SLM_IP::client() ), 0, 6 ) );
		}
		return 'S' . str_pad( (string) $id, 6, '0', STR_PAD_LEFT );
	}
}
