<?php
/**
 * Administration screens (section 5): dashboard, log, blocks and lists, settings.
 * The interface only reads: it never recomputes a security decision (section 3.7).
 *
 * @package L2SLM
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class L2SLM_Admin {

	const SLUG = 'l2s-login-monitor';

	public static function init() {
		require_once __DIR__ . '/class-admin-sessions.php';
		require_once __DIR__ . '/class-admin-docs.php';
		require_once __DIR__ . '/class-admin-setup.php';
		L2SLM_Admin_Sessions::init();
		L2SLM_Admin_Setup::init();
		add_action( 'admin_menu', array( __CLASS__, 'menu' ) );
		add_action( 'admin_init', array( __CLASS__, 'register_settings' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'assets' ) );
		add_action( 'admin_notices', array( __CLASS__, 'notices' ) );
		add_action( 'admin_post_l2slm_export', array( __CLASS__, 'export_csv' ) );
		add_action( 'admin_post_l2slm_unblock', array( __CLASS__, 'unblock' ) );
		add_action( 'admin_post_l2slm_block', array( __CLASS__, 'block' ) );
		add_filter( 'plugin_action_links_' . plugin_basename( L2SLM_FILE ), array( __CLASS__, 'action_links' ) );
	}

	public static function menu() {
		$view = L2SLM_Plugin::CAP_VIEW;
		add_menu_page(
			'L2S Login Monitor',
			'L2S Login Monitor',
			$view,
			self::SLUG,
			array( __CLASS__, 'page_dashboard' ),
			// Same family as the L2S Login OTP 2FA menu icon: shield with the L2S network motif cut out.
			// Position 77: right below L2S Login OTP 2FA (76), between Tools and Settings.
			'data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAxMDAgMTAwIj48cGF0aCBmaWxsPSIjYTdhYWFkIiBmaWxsLXJ1bGU9ImV2ZW5vZGQiIGQ9Ik01MCA4IEw4NCAyMCBWNDcgQzg0IDcwIDY5IDg2IDUwIDk0IEMzMSA4NiAxNiA3MCAxNiA0NyBWMjAgWiBNMzkgNTIgQTExIDExIDAgMSAwIDYxIDUyIEExMSAxMSAwIDEgMCAzOSA1MiBaIE00My41IDI5IEE2LjUgNi41IDAgMSAwIDU2LjUgMjkgQTYuNSA2LjUgMCAxIDAgNDMuNSAyOSBaIE02MS41IDYzIEE2LjUgNi41IDAgMSAwIDc0LjUgNjMgQTYuNSA2LjUgMCAxIDAgNjEuNSA2MyBaIE0yNS41IDYzIEE2LjUgNi41IDAgMSAwIDM4LjUgNjMgQTYuNSA2LjUgMCAxIDAgMjUuNSA2MyBaIi8+PC9zdmc+',
			77
		);
		add_submenu_page( self::SLUG, __( 'Overview', 'l2s-login-monitor' ), __( 'Overview', 'l2s-login-monitor' ), $view, self::SLUG, array( __CLASS__, 'page_dashboard' ) );
		add_submenu_page( self::SLUG, __( 'Login log', 'l2s-login-monitor' ), __( 'Login log', 'l2s-login-monitor' ), $view, self::SLUG . '-log', array( __CLASS__, 'page_log' ) );
		add_submenu_page( self::SLUG, __( 'Active sessions', 'l2s-login-monitor' ), __( 'Active sessions', 'l2s-login-monitor' ), $view, L2SLM_Admin_Sessions::PAGE, array( 'L2SLM_Admin_Sessions', 'page' ) );
		add_submenu_page( self::SLUG, __( 'Blocks and lists', 'l2s-login-monitor' ), __( 'Blocks and lists', 'l2s-login-monitor' ), 'manage_options', self::SLUG . '-blocks', array( __CLASS__, 'page_blocks' ) );
		add_submenu_page( self::SLUG, __( 'Settings', 'l2s-login-monitor' ), __( 'Settings', 'l2s-login-monitor' ), 'manage_options', self::SLUG . '-settings', array( __CLASS__, 'page_settings' ) );
		add_submenu_page( self::SLUG, __( 'Setup assistant', 'l2s-login-monitor' ), __( 'Setup assistant', 'l2s-login-monitor' ), 'manage_options', L2SLM_Admin_Setup::PAGE, array( 'L2SLM_Admin_Setup', 'page' ) );
		add_submenu_page( self::SLUG, __( 'Documentation', 'l2s-login-monitor' ), __( 'Documentation', 'l2s-login-monitor' ), $view, L2SLM_Admin_Docs::PAGE, array( 'L2SLM_Admin_Docs', 'page' ) );
	}

	public static function assets( $hook ) {
		if ( false === strpos( (string) $hook, self::SLUG ) ) {
			return;
		}
		wp_enqueue_style( 'l2s-login-monitor-admin', L2SLM_URL . 'assets/css/admin.css', array(), L2SLM_VERSION );
	}

	public static function action_links( $links ) {
		array_unshift( $links, '<a href="' . esc_url( admin_url( 'admin.php?page=' . self::SLUG . '-settings' ) ) . '">' . esc_html__( 'Settings', 'l2s-login-monitor' ) . '</a>' );
		$links[] = '<a href="' . esc_url( admin_url( 'admin.php?page=' . L2SLM_Admin_Docs::PAGE ) ) . '">' . esc_html__( 'Documentation', 'l2s-login-monitor' ) . '</a>';
		return $links;
	}

	public static function notices() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$db_error = get_option( L2SLM_Plugin::DB_ERROR );
		if ( is_array( $db_error ) && ( self::on_plugin_screen() || self::on_plugins_list() ) ) {
			echo '<div class="notice notice-error"><p>';
			echo esc_html(
				sprintf(
					/* translators: %s: list of database table names. */
					__( 'L2S Login Monitor could not create its database tables (%s). Nothing is logged or blocked until they exist. The plugin tries again on the next admin page; if this message stays, check the database user rights or contact your host.', 'l2s-login-monitor' ),
					implode( ', ', array_map( 'sanitize_key', (array) $db_error['tables'] ) )
				)
			);
			if ( ! empty( $db_error['error'] ) ) {
				echo '<br><code>' . esc_html( $db_error['error'] ) . '</code>';
			}
			echo '</p></div>';
		}
		if ( get_transient( 'l2slm_activated' ) && ( self::on_plugins_list() || self::on_plugin_screen() ) ) {
			delete_transient( 'l2slm_activated' );
			echo '<div class="notice notice-success is-dismissible"><p>';
			echo esc_html__( 'L2S Login Monitor is active in observation mode: logins are logged, nothing is blocked yet. Your current IP address is on the whitelist.', 'l2s-login-monitor' );
			echo ' <a href="' . esc_url( L2SLM_Admin_Setup::url() ) . '">' . esc_html__( 'Start the setup assistant', 'l2s-login-monitor' ) . '</a></p></div>';
		} elseif ( ! L2SLM_Settings::get( 'setup_done' ) && self::on_plugin_screen() ) {
			echo '<div class="notice notice-info"><p>' . esc_html__( 'L2S Login Monitor is not set up yet: it runs in observation mode with the default settings.', 'l2s-login-monitor' );
			echo ' <a href="' . esc_url( L2SLM_Admin_Setup::url() ) . '">' . esc_html__( 'Start the setup assistant', 'l2s-login-monitor' ) . '</a></p></div>';
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display only.
		if ( isset( $_GET['l2slm_msg'] ) ) {
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended
			$msg  = sanitize_key( wp_unslash( $_GET['l2slm_msg'] ) );
			$text = array(
				'unblocked' => __( 'Block removed.', 'l2s-login-monitor' ),
				'blocked'   => __( 'IP address blocked.', 'l2s-login-monitor' ),
				'invalid'   => __( 'Invalid IP address.', 'l2s-login-monitor' ),
				'own_ip'    => __( 'You cannot block your own IP address.', 'l2s-login-monitor' ),
				'setup_done' => __( 'L2S Login Monitor is set up. Check the log in a few days, then switch to blocking mode if you started in observation mode.', 'l2s-login-monitor' ),
			);
			if ( isset( $text[ $msg ] ) ) {
				printf( '<div class="notice notice-info is-dismissible"><p>%s</p></div>', esc_html( $text[ $msg ] ) );
			}
		}
	}

	/** Is the current admin screen the Plugins list? */
	private static function on_plugins_list() {
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		return $screen && 'plugins' === $screen->id;
	}

	/** Is the current admin screen one of the L2S Login Monitor pages (but not the assistant)? */
	private static function on_plugin_screen() {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display only.
		$page = isset( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : '';
		return 0 === strpos( $page, self::SLUG ) && L2SLM_Admin_Setup::PAGE !== $page;
	}

	/* --------------------------------------------------------------------- Dashboard */

	public static function page_dashboard() {
		if ( ! current_user_can( L2SLM_Plugin::CAP_VIEW ) ) {
			return;
		}
		$c       = L2SLM_Logger::counts_since( 24 );
		$blocks  = count( L2SLM_Blocker::active() );
		$latest  = L2SLM_Logger::query( array(), 10, 1 );
		$mode_ok = L2SLM_Settings::is_blocking();
		?>
		<div class="wrap l2s-login-monitor">
			<h1>L2S Login Monitor <span class="l2slm-mode <?php echo $mode_ok ? 'is-block' : 'is-observe'; ?>"><?php echo $mode_ok ? esc_html__( 'Mode: blocking', 'l2s-login-monitor' ) : esc_html__( 'Mode: observation', 'l2s-login-monitor' ); ?></span></h1>

			<div class="l2slm-cards">
				<?php
				self::card( __( 'Logins (24 h)', 'l2s-login-monitor' ), $c['success'] );
				self::card( __( 'Failures (24 h)', 'l2s-login-monitor' ), $c['failure'] );
				self::card( __( 'Active blocks', 'l2s-login-monitor' ), $blocks );
				self::card( __( 'Active sessions', 'l2s-login-monitor' ), L2SLM_Sessions::count_all() );
				self::card( __( 'Suspicious (24 h)', 'l2s-login-monitor' ), $c['suspicious'], $c['suspicious'] > 0 );
				?>
			</div>

			<div class="l2slm-columns">
				<div class="l2slm-panel">
					<h2><?php esc_html_e( 'Latest events', 'l2s-login-monitor' ); ?></h2>
					<?php self::events_table( $latest['rows'], true ); ?>
					<p><a class="button" href="<?php echo esc_url( admin_url( 'admin.php?page=' . self::SLUG . '-log' ) ); ?>"><?php esc_html_e( 'Open the full log', 'l2s-login-monitor' ); ?></a></p>
				</div>
				<div class="l2slm-panel">
					<h2><?php esc_html_e( 'Protection check', 'l2s-login-monitor' ); ?></h2>
					<ul class="l2slm-health">
						<?php foreach ( self::health_check() as $item ) : ?>
							<li class="is-<?php echo esc_attr( $item['status'] ); ?>"><span class="l2slm-dot"></span><?php echo esc_html( $item['label'] ); ?><?php if ( ! empty( $item['url'] ) ) : ?> <a href="<?php echo esc_url( $item['url'] ); ?>"><?php echo esc_html( $item['link'] ); ?></a><?php endif; ?></li>
						<?php endforeach; ?>
					</ul>
				</div>
			</div>
		</div>
		<?php
	}

	private static function card( $label, $value, $warn = false ) {
		printf(
			'<div class="l2slm-card%s"><span class="l2slm-card-label">%s</span><span class="l2slm-card-value">%s</span></div>',
			$warn ? ' is-warn' : '',
			esc_html( $label ),
			esc_html( number_format_i18n( (int) $value ) )
		);
	}

	/**
	 * F-37 Security Health Check.
	 *
	 * @return array[] label, status (ok|warn|bad).
	 */
	public static function health_check() {
		if ( ! function_exists( 'is_plugin_active' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$items = array();

		$items[] = L2SLM_Settings::is_blocking()
			? array(
				'status' => 'ok',
				'label'  => __( 'Blocking mode is on', 'l2s-login-monitor' ),
			)
			: array(
				'status' => 'warn',
				'label'  => __( 'Observation mode: attacks are logged but not blocked', 'l2s-login-monitor' ),
			);

		$xmlrpc  = L2SLM_Settings::get( 'xmlrpc' );
		$items[] = 'on' === $xmlrpc
			? array(
				'status' => 'warn',
				'label'  => __( 'XML-RPC is fully enabled (system.multicall allowed)', 'l2s-login-monitor' ),
			)
			: array(
				'status' => 'ok',
				'label'  => 'off' === $xmlrpc ? __( 'XML-RPC is disabled', 'l2s-login-monitor' ) : __( 'XML-RPC: multiple calls are blocked', 'l2s-login-monitor' ),
			);

		$https   = 0 === strpos( home_url(), 'https://' ) && 0 === strpos( site_url(), 'https://' );
		$items[] = $https
			? array(
				'status' => 'ok',
				'label'  => __( 'The site uses HTTPS', 'l2s-login-monitor' ),
			)
			: array(
				'status' => 'bad',
				'label'  => __( 'The site does not use HTTPS: passwords travel unencrypted', 'l2s-login-monitor' ),
			);

		$admins  = count(
			get_users(
				array(
					'role'   => 'administrator',
					'fields' => 'ID',
					'number' => 50,
				)
			)
		);
		$items[] = array(
			'status' => $admins > 3 ? 'warn' : 'ok',
			/* translators: %d: number of administrators. */
			'label'  => sprintf( _n( '%d administrator account', '%d administrator accounts', $admins, 'l2s-login-monitor' ), $admins ),
		);

		$items[] = L2SLM_OTP2FA_Bridge::active()
			? array(
				'status' => 'ok',
				'label'  => __( 'L2S Login OTP 2FA is active (two-factor authentication)', 'l2s-login-monitor' ),
			)
			: array(
				'status' => 'warn',
				'label'  => __( 'No two-factor authentication: install L2S Login OTP 2FA', 'l2s-login-monitor' ),
				'url'    => current_user_can( 'install_plugins' )
					? admin_url( 'plugin-install.php?tab=plugin-information&plugin=l2s-login-otp-2fa' )
					: 'https://wordpress.org/plugins/l2s-login-otp-2fa/',
				'link'   => __( 'Install', 'l2s-login-monitor' ),
			);

		$core    = get_site_transient( 'update_core' );
		$update  = is_object( $core ) && ! empty( $core->updates ) && isset( $core->updates[0]->response ) && 'upgrade' === $core->updates[0]->response;
		$items[] = $update
			? array(
				'status' => 'bad',
				'label'  => __( 'A WordPress update is available', 'l2s-login-monitor' ),
			)
			: array(
				'status' => 'ok',
				'label'  => __( 'WordPress is up to date', 'l2s-login-monitor' ),
			);

		$others = array(
			'wordfence/wordfence.php'                   => 'Wordfence',
			'better-wp-security/better-wp-security.php' => 'Solid Security',
			'limit-login-attempts-reloaded/limit-login-attempts-reloaded.php' => 'Limit Login Attempts Reloaded',
			'all-in-one-wp-security-and-firewall/wp-security.php' => 'All-In-One Security',
			'wp-cerber/wp-cerber.php'                   => 'WP Cerber',
		);
		foreach ( $others as $file => $name ) {
			if ( is_plugin_active( $file ) ) {
				$items[] = array(
					'status' => 'warn',
					/* translators: %s: plugin name. */
					'label'  => sprintf( __( '%s is also active: two login protections can conflict', 'l2s-login-monitor' ), $name ),
				);
			}
		}

		$items[] = L2SLM_Settings::get( 'alert_on_block' ) || L2SLM_Settings::get( 'alert_on_suspect' )
			? array(
				'status' => 'ok',
				/* translators: %s: e-mail address. */
				'label'  => sprintf( __( 'E-mail alerts go to %s', 'l2s-login-monitor' ), L2SLM_Settings::alert_email() ),
			)
			: array(
				'status' => 'warn',
				'label'  => __( 'E-mail alerts are off', 'l2s-login-monitor' ),
			);

		return $items;
	}

	/* --------------------------------------------------------------------- Log */

	private static function log_filters() {
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- read-only filters.
		$f = array();
		foreach ( array( 'type', 'result', 'entry_point', 'user', 'ip', 'min_score', 'from', 'to' ) as $key ) {
			$f[ $key ] = isset( $_GET[ $key ] ) ? sanitize_text_field( wp_unslash( $_GET[ $key ] ) ) : '';
		}
		// phpcs:enable
		foreach ( array( 'from', 'to' ) as $key ) {
			if ( '' !== $f[ $key ] && ! preg_match( '/^\d{4}-\d{2}-\d{2}$/', $f[ $key ] ) ) {
				$f[ $key ] = '';
			}
		}
		$query = $f;
		if ( '' !== $query['from'] ) {
			$query['from'] = get_gmt_from_date( $query['from'] . ' 00:00:00' );
		}
		if ( '' !== $query['to'] ) {
			$query['to'] = get_gmt_from_date( $query['to'] . ' 23:59:59' );
		}
		return array( $f, $query );
	}

	public static function page_log() {
		if ( ! current_user_can( L2SLM_Plugin::CAP_VIEW ) ) {
			return;
		}
		list( $f, $query ) = self::log_filters();
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$page   = isset( $_GET['paged'] ) ? max( 1, (int) $_GET['paged'] ) : 1;
		$result = L2SLM_Logger::query( $query, 50, $page );

		$types   = array( '', 'login_success', 'login_failed', 'login_blocked', 'logout', 'block_added', 'app_password_used', 'app_password_failed', 'cookie_invalid', 'password_reset_requested', 'password_reset_done', 'user_registered', 'role_changed', 'session_revoked', 'session_revoked_used', 'session_hijack', 'session_device_changed', 'new_device_notice', 'not_me', 'host_mismatch', 'user_enumeration', 'redirect_refused', 'settings_changed', 'otp', 'otp_required' );
		$results = array( '', 'success', 'failure', 'blocked', 'info' );
		$entries = array( '', 'wp-login', 'woocommerce', 'xmlrpc', 'rest', 'admin-ajax', 'other' );
		?>
		<div class="wrap l2s-login-monitor">
			<h1><?php esc_html_e( 'Login log', 'l2s-login-monitor' ); ?></h1>
			<form method="get" class="l2slm-filters">
				<input type="hidden" name="page" value="<?php echo esc_attr( self::SLUG . '-log' ); ?>">
				<label><?php esc_html_e( 'From', 'l2s-login-monitor' ); ?> <input type="date" name="from" value="<?php echo esc_attr( $f['from'] ); ?>"></label>
				<label><?php esc_html_e( 'To', 'l2s-login-monitor' ); ?> <input type="date" name="to" value="<?php echo esc_attr( $f['to'] ); ?>"></label>
				<?php
				self::select( 'type', $types, $f['type'], __( 'All types', 'l2s-login-monitor' ) );
				self::select( 'result', $results, $f['result'], __( 'All results', 'l2s-login-monitor' ) );
				self::select( 'entry_point', $entries, $f['entry_point'], __( 'All entry points', 'l2s-login-monitor' ) );
				?>
				<input type="text" name="user" placeholder="<?php esc_attr_e( 'User', 'l2s-login-monitor' ); ?>" value="<?php echo esc_attr( $f['user'] ); ?>">
				<input type="text" name="ip" placeholder="<?php esc_attr_e( 'IP address', 'l2s-login-monitor' ); ?>" value="<?php echo esc_attr( $f['ip'] ); ?>">
				<input type="number" name="min_score" min="0" max="100" placeholder="<?php esc_attr_e( 'Score ≥', 'l2s-login-monitor' ); ?>" value="<?php echo esc_attr( $f['min_score'] ); ?>">
				<button class="button"><?php esc_html_e( 'Filter', 'l2s-login-monitor' ); ?></button>
				<a class="button" href="<?php echo esc_url( wp_nonce_url( add_query_arg( array_merge( array_filter( $f ), array( 'action' => 'l2slm_export' ) ), admin_url( 'admin-post.php' ) ), 'l2slm_export' ) ); ?>"><?php esc_html_e( 'Export CSV', 'l2s-login-monitor' ); ?></a>
			</form>

			<?php self::events_table( $result['rows'], false ); ?>

			<?php
			$pages = (int) ceil( $result['total'] / 50 );
			if ( $pages > 1 ) {
				echo '<div class="tablenav"><div class="tablenav-pages">';
				echo wp_kses_post(
					paginate_links(
						array(
							'base'    => add_query_arg( 'paged', '%#%' ),
							'format'  => '',
							'current' => $page,
							'total'   => $pages,
						)
					)
				);
				echo '</div></div>';
			}
			?>
		</div>
		<?php
	}

	private static function select( $name, array $options, $current, $all_label ) {
		printf( '<select name="%s">', esc_attr( $name ) );
		foreach ( $options as $value ) {
			printf( '<option value="%s"%s>%s</option>', esc_attr( $value ), selected( $current, $value, false ), esc_html( '' === $value ? $all_label : self::label( $value ) ) );
		}
		echo '</select>';
	}

	/** Readable labels for event types and results. */
	public static function label( $code ) {
		$labels = array(
			'login_success'            => __( 'Login', 'l2s-login-monitor' ),
			'login_failed'             => __( 'Failed login', 'l2s-login-monitor' ),
			'login_blocked'            => __( 'Blocked login', 'l2s-login-monitor' ),
			'logout'                   => __( 'Logout', 'l2s-login-monitor' ),
			'block_added'              => __( 'Block added', 'l2s-login-monitor' ),
			'block_removed'            => __( 'Block removed', 'l2s-login-monitor' ),
			'app_password_used'        => __( 'Application password', 'l2s-login-monitor' ),
			'app_password_failed'      => __( 'Application password refused', 'l2s-login-monitor' ),
			'cookie_invalid'           => __( 'Invalid cookie', 'l2s-login-monitor' ),
			'password_reset_requested' => __( 'Password reset requested', 'l2s-login-monitor' ),
			'password_reset_done'      => __( 'Password reset', 'l2s-login-monitor' ),
			'user_registered'          => __( 'New account', 'l2s-login-monitor' ),
			'role_changed'             => __( 'Role changed', 'l2s-login-monitor' ),
			'user_enumeration'         => __( 'Username scan', 'l2s-login-monitor' ),
			'redirect_refused'         => __( 'Redirect refused', 'l2s-login-monitor' ),
			'settings_changed'         => __( 'Settings changed', 'l2s-login-monitor' ),
			'monitor_deactivated'       => __( 'Login Monitor deactivated', 'l2s-login-monitor' ),
			'otp'                      => __( 'Verification code', 'l2s-login-monitor' ),
			'session_revoked'          => __( 'Session closed', 'l2s-login-monitor' ),
			'session_revoked_used'     => __( 'Access with a closed session', 'l2s-login-monitor' ),
			'session_hijack'           => __( 'Session reused elsewhere', 'l2s-login-monitor' ),
			'session_device_changed'   => __( 'Session: other browser', 'l2s-login-monitor' ),
			'new_device_notice'        => __( 'E-mail to the user', 'l2s-login-monitor' ),
			'not_me'                   => __( '"This was not me"', 'l2s-login-monitor' ),
			'host_mismatch'            => __( 'Reset with a foreign Host', 'l2s-login-monitor' ),
			'otp_required'             => __( 'Code required (risk)', 'l2s-login-monitor' ),
			'success'                  => __( 'Success', 'l2s-login-monitor' ),
			'failure'                  => __( 'Failure', 'l2s-login-monitor' ),
			'blocked'                  => __( 'Blocked', 'l2s-login-monitor' ),
			'info'                     => __( 'Info', 'l2s-login-monitor' ),
		);
		return isset( $labels[ $code ] ) ? $labels[ $code ] : $code;
	}

	/** Every value from the log is untrusted (User-Agent, typed login): always escaped. */
	private static function events_table( array $rows, $compact ) {
		if ( ! $rows ) {
			echo '<p>' . esc_html__( 'No event yet.', 'l2s-login-monitor' ) . '</p>';
			return;
		}
		$suspect = (int) L2SLM_Settings::get( 'risk_suspect' );
		$warning = (int) L2SLM_Settings::get( 'risk_warning' );
		?>
		<table class="widefat striped l2slm-log">
			<thead><tr>
				<th><?php esc_html_e( 'Date', 'l2s-login-monitor' ); ?></th>
				<th><?php esc_html_e( 'Event', 'l2s-login-monitor' ); ?></th>
				<th><?php esc_html_e( 'Result', 'l2s-login-monitor' ); ?></th>
				<th><?php esc_html_e( 'User', 'l2s-login-monitor' ); ?></th>
				<th><?php esc_html_e( 'IP address', 'l2s-login-monitor' ); ?></th>
				<?php if ( ! $compact ) : ?>
					<th><?php esc_html_e( 'Country', 'l2s-login-monitor' ); ?></th>
					<th><?php esc_html_e( 'Device', 'l2s-login-monitor' ); ?></th>
					<th><?php esc_html_e( 'Entry point', 'l2s-login-monitor' ); ?></th>
				<?php endif; ?>
				<th><?php esc_html_e( 'Score', 'l2s-login-monitor' ); ?></th>
				<?php if ( ! $compact ) : ?>
					<th><?php esc_html_e( 'Decision', 'l2s-login-monitor' ); ?></th>
				<?php endif; ?>
			</tr></thead>
			<tbody>
			<?php foreach ( $rows as $r ) : ?>
				<?php
				$user  = $r['user_id'] ? get_userdata( (int) $r['user_id'] ) : null;
				$who   = $user ? $user->user_login : $r['login_entered'];
				$score = null === $r['risk_score'] ? '' : (int) $r['risk_score'];
				$cls   = '';
				if ( '' !== $score ) {
					$cls = $score >= $suspect ? 'is-suspect' : ( $score >= $warning ? 'is-warning' : '' );
				}
				$signals = $r['signals'] ? json_decode( $r['signals'], true ) : array();
				$title   = array();
				foreach ( (array) $signals as $name => $weight ) {
					$title[] = $name . ' ' . $weight;
				}
				?>
				<tr>
					<td><?php echo esc_html( get_date_from_gmt( $r['created_at'], 'Y-m-d H:i:s' ) ); ?></td>
					<td><?php echo esc_html( self::label( $r['event_type'] ) ); ?></td>
					<td><span class="l2slm-result is-<?php echo esc_attr( $r['result'] ); ?>"><?php echo esc_html( self::label( $r['result'] ) ); ?></span></td>
					<td><?php echo esc_html( $who ); ?></td>
					<td><code><?php echo esc_html( L2SLM_IP::from_storage( $r['ip'] ) ); ?></code></td>
					<?php if ( ! $compact ) : ?>
						<td><?php echo esc_html( $r['country'] ); ?></td>
						<td title="<?php echo esc_attr( $r['user_agent'] ); ?>"><?php echo esc_html( $r['device_label'] ); ?></td>
						<td><?php echo esc_html( $r['entry_point'] ); ?></td>
					<?php endif; ?>
					<td class="<?php echo esc_attr( $cls ); ?>" title="<?php echo esc_attr( implode( ', ', $title ) ); ?>"><?php echo '' === $score ? '–' : esc_html( (string) $score ); ?></td>
					<?php if ( ! $compact ) : ?>
						<td><?php echo esc_html( trim( $r['rule_id'] . ' ' . $r['action'] . ' ' . $r['details'] ) ); ?></td>
					<?php endif; ?>
				</tr>
			<?php endforeach; ?>
			</tbody>
		</table>
		<?php
	}

	/** CSV export, protected against formula injection (section 8). */
	public static function export_csv() {
		if ( ! current_user_can( L2SLM_Plugin::CAP_VIEW ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'l2s-login-monitor' ), 403 );
		}
		check_admin_referer( 'l2slm_export' );
		list( , $query ) = self::log_filters();
		$result          = L2SLM_Logger::query( $query, 50000, 1 );

		L2SLM_Logger::log(
			array(
				'event_type' => 'log_exported',
				'result'     => L2SLM_Logger::INFO,
				'user_id'    => get_current_user_id(),
				'details'    => (string) count( $result['rows'] ) . ' rows',
			)
		);

		nocache_headers();
		header( 'Content-Type: text/csv; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename=l2s-login-monitor-log-' . gmdate( 'Y-m-d' ) . '.csv' );

		$out = fopen( 'php://output', 'w' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- streaming to the browser.
		fwrite( $out, "\xEF\xBB\xBF" ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- UTF-8 BOM for Excel.
		fputcsv( $out, array( 'date_utc', 'event', 'result', 'user', 'ip', 'country', 'city', 'device', 'user_agent', 'entry_point', 'method', 'score', 'signals', 'rule', 'action', 'details' ) );
		foreach ( $result['rows'] as $r ) {
			$user = $r['user_id'] ? get_userdata( (int) $r['user_id'] ) : null;
			$line = array(
				$r['created_at'],
				$r['event_type'],
				$r['result'],
				$user ? $user->user_login : $r['login_entered'],
				L2SLM_IP::from_storage( $r['ip'] ),
				$r['country'],
				$r['city'],
				$r['device_label'],
				$r['user_agent'],
				$r['entry_point'],
				$r['auth_method'],
				null === $r['risk_score'] ? '' : $r['risk_score'],
				(string) $r['signals'],
				$r['rule_id'],
				$r['action'],
				$r['details'],
			);
			fputcsv( $out, array_map( array( __CLASS__, 'csv_safe' ), $line ) );
		}
		fclose( $out ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		L2SLM_Logger::flush();
		exit;
	}

	public static function csv_safe( $value ) {
		$value = (string) $value;
		if ( '' !== $value && in_array( $value[0], array( '=', '+', '-', '@', "\t", "\r" ), true ) ) {
			$value = "'" . $value;
		}
		return $value;
	}

	/* --------------------------------------------------------------------- Blocks */

	public static function page_blocks() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$blocks = L2SLM_Blocker::active();
		?>
		<div class="wrap l2s-login-monitor">
			<h1><?php esc_html_e( 'Blocks and lists', 'l2s-login-monitor' ); ?></h1>
			<?php if ( ! L2SLM_Settings::is_blocking() ) : ?>
				<div class="notice notice-warning inline"><p><?php esc_html_e( 'Observation mode: automatic blocks are not created. Manual blocks and the blacklist still apply.', 'l2s-login-monitor' ); ?></p></div>
			<?php endif; ?>

			<h2><?php esc_html_e( 'Block an IP address', 'l2s-login-monitor' ); ?></h2>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="l2slm-inline-form">
				<input type="hidden" name="action" value="l2slm_block">
				<?php wp_nonce_field( 'l2slm_block' ); ?>
				<input type="text" name="ip" placeholder="203.0.113.5" required>
				<select name="minutes">
					<option value="60"><?php esc_html_e( '1 hour', 'l2s-login-monitor' ); ?></option>
					<option value="1440"><?php esc_html_e( '24 hours', 'l2s-login-monitor' ); ?></option>
					<option value="10080"><?php esc_html_e( '7 days', 'l2s-login-monitor' ); ?></option>
					<option value="0"><?php esc_html_e( 'Permanent', 'l2s-login-monitor' ); ?></option>
				</select>
				<button class="button button-primary"><?php esc_html_e( 'Block', 'l2s-login-monitor' ); ?></button>
			</form>

			<h2><?php esc_html_e( 'Active blocks', 'l2s-login-monitor' ); ?></h2>
			<?php if ( ! $blocks ) : ?>
				<p><?php esc_html_e( 'No active block.', 'l2s-login-monitor' ); ?></p>
			<?php else : ?>
				<table class="widefat striped">
					<thead><tr>
						<th><?php esc_html_e( 'Reference', 'l2s-login-monitor' ); ?></th>
						<th><?php esc_html_e( 'Type', 'l2s-login-monitor' ); ?></th>
						<th><?php esc_html_e( 'Value', 'l2s-login-monitor' ); ?></th>
						<th><?php esc_html_e( 'Reason', 'l2s-login-monitor' ); ?></th>
						<th><?php esc_html_e( 'Source', 'l2s-login-monitor' ); ?></th>
						<th><?php esc_html_e( 'Expires', 'l2s-login-monitor' ); ?></th>
						<th><?php esc_html_e( 'Hits', 'l2s-login-monitor' ); ?></th>
						<th></th>
					</tr></thead>
					<tbody>
					<?php foreach ( $blocks as $b ) : ?>
						<tr>
							<td><code><?php echo esc_html( L2SLM_Collector::reference( $b ) ); ?></code></td>
							<td><?php echo esc_html( $b['type'] ); ?></td>
							<td><code><?php echo esc_html( $b['value'] ); ?></code></td>
							<td><?php echo esc_html( $b['reason'] ); ?></td>
							<td><?php echo esc_html( $b['source'] ); ?></td>
							<td><?php echo $b['expires_at'] ? esc_html( get_date_from_gmt( $b['expires_at'], 'Y-m-d H:i' ) ) : esc_html__( 'Permanent', 'l2s-login-monitor' ); ?></td>
							<td><?php echo esc_html( (string) (int) $b['hits'] ); ?></td>
							<td>
								<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
									<input type="hidden" name="action" value="l2slm_unblock">
									<input type="hidden" name="id" value="<?php echo esc_attr( (string) (int) $b['id'] ); ?>">
									<?php wp_nonce_field( 'l2slm_unblock' ); ?>
									<button class="button button-small"><?php esc_html_e( 'Unblock', 'l2s-login-monitor' ); ?></button>
								</form>
							</td>
						</tr>
					<?php endforeach; ?>
					</tbody>
				</table>
			<?php endif; ?>
			<p><?php esc_html_e( 'Whitelist, blacklist and CIDR ranges are edited in Settings.', 'l2s-login-monitor' ); ?></p>
		</div>
		<?php
	}

	public static function unblock() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'l2s-login-monitor' ), 403 );
		}
		check_admin_referer( 'l2slm_unblock' );
		$id = isset( $_POST['id'] ) ? (int) $_POST['id'] : 0;
		if ( $id && L2SLM_Blocker::remove( $id ) ) {
			L2SLM_Logger::log(
				array(
					'event_type' => L2SLM_Logger::BLOCK_REMOVED,
					'result'     => L2SLM_Logger::INFO,
					'user_id'    => get_current_user_id(),
					'details'    => 'ref ' . L2SLM_Collector::reference( array( 'id' => $id ) ),
				)
			);
		}
		wp_safe_redirect( admin_url( 'admin.php?page=' . self::SLUG . '-blocks&l2slm_msg=unblocked' ) );
		exit;
	}

	public static function block() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'l2s-login-monitor' ), 403 );
		}
		check_admin_referer( 'l2slm_block' );
		$ip      = isset( $_POST['ip'] ) ? L2SLM_IP::normalize( sanitize_text_field( wp_unslash( $_POST['ip'] ) ) ) : '';
		$minutes = isset( $_POST['minutes'] ) ? max( 0, (int) $_POST['minutes'] ) : 60;
		$msg     = 'blocked';
		if ( '' === $ip ) {
			$msg = 'invalid';
		} elseif ( L2SLM_IP::client() === $ip ) {
			$msg = 'own_ip';
		} else {
			L2SLM_Blocker::add( L2SLM_Blocker::TYPE_IP, $ip, 'manual', 'manual', $minutes );
			L2SLM_Logger::log(
				array(
					'event_type' => L2SLM_Logger::BLOCK_ADDED,
					'result'     => L2SLM_Logger::INFO,
					'ip'         => $ip,
					'user_id'    => get_current_user_id(),
					'action'     => 'manual',
				)
			);
		}
		wp_safe_redirect( admin_url( 'admin.php?page=' . self::SLUG . '-blocks&l2slm_msg=' . $msg ) );
		exit;
	}

	/* --------------------------------------------------------------------- Settings */

	public static function register_settings() {
		register_setting(
			'l2slm',
			L2SLM_Settings::OPTION,
			array(
				'type'              => 'array',
				'sanitize_callback' => array( 'L2SLM_Settings', 'sanitize' ),
			)
		);
	}

	public static function page_settings() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$s = L2SLM_Settings::all();
		$n = L2SLM_Settings::OPTION;
		?>
		<div class="wrap l2s-login-monitor">
			<h1><?php esc_html_e( 'L2S Login Monitor settings', 'l2s-login-monitor' ); ?></h1>
			<form method="post" action="options.php">
				<?php settings_fields( 'l2slm' ); ?>

				<h2><?php esc_html_e( 'General', 'l2s-login-monitor' ); ?></h2>
				<table class="form-table">
					<tr>
						<th><?php esc_html_e( 'Mode', 'l2s-login-monitor' ); ?></th>
						<td>
							<label><input type="radio" name="<?php echo esc_attr( $n ); ?>[mode]" value="observe" <?php checked( $s['mode'], 'observe' ); ?>> <?php esc_html_e( 'Observation: log only, block nothing (test period)', 'l2s-login-monitor' ); ?></label><br>
							<label><input type="radio" name="<?php echo esc_attr( $n ); ?>[mode]" value="block" <?php checked( $s['mode'], 'block' ); ?>> <?php esc_html_e( 'Blocking: apply the limits', 'l2s-login-monitor' ); ?></label>
						</td>
					</tr>
				</table>

				<h2><?php esc_html_e( 'Login attempts', 'l2s-login-monitor' ); ?></h2>
				<table class="form-table">
					<?php
					self::number( $n, 'window_minutes', $s, __( 'Counting window (minutes)', 'l2s-login-monitor' ) );
					self::number( $n, 'limit_ip_user', $s, __( 'Failures for one IP on one account', 'l2s-login-monitor' ), __( 'The IP is blocked for this account only. The account stays usable from other places.', 'l2s-login-monitor' ) );
					self::number( $n, 'limit_ip', $s, __( 'Failures for one IP on any account', 'l2s-login-monitor' ), __( 'The IP is blocked for every account.', 'l2s-login-monitor' ) );
					self::number( $n, 'limit_user', $s, __( 'Failures on one account from many IPs', 'l2s-login-monitor' ), __( 'Alert only: the account is never locked, so an attacker cannot lock you out.', 'l2s-login-monitor' ) );
					self::number( $n, 'block_minutes', $s, __( 'First block duration (minutes)', 'l2s-login-monitor' ), __( 'Doubles on each new block within 24 hours, up to 24 hours.', 'l2s-login-monitor' ) );
					?>
				</table>

				<h2><?php esc_html_e( 'IP lists', 'l2s-login-monitor' ); ?></h2>
				<table class="form-table">
					<?php
					/* translators: %s: current IP address. */
					self::textarea( $n, 'whitelist', implode( "\n", (array) $s['whitelist'] ), __( 'Whitelist', 'l2s-login-monitor' ), sprintf( __( 'One IP or CIDR range per line. Never blocked. Your current address: %s', 'l2s-login-monitor' ), L2SLM_IP::client() ) );
					self::textarea( $n, 'blacklist', implode( "\n", (array) $s['blacklist'] ), __( 'Blacklist', 'l2s-login-monitor' ), __( 'One IP or CIDR range per line. Always refused at login.', 'l2s-login-monitor' ) );
					self::textarea( $n, 'trusted_proxies', implode( "\n", (array) $s['trusted_proxies'] ), __( 'Trusted proxies', 'l2s-login-monitor' ), __( 'Only behind these addresses (CDN, load balancer) is the forwarded client IP read. Leave empty if the site is reached directly.', 'l2s-login-monitor' ) );
					?>
					<tr>
						<th><?php esc_html_e( 'Client IP header', 'l2s-login-monitor' ); ?></th>
						<td>
							<select name="<?php echo esc_attr( $n ); ?>[proxy_header]">
								<option value="HTTP_X_FORWARDED_FOR" <?php selected( $s['proxy_header'], 'HTTP_X_FORWARDED_FOR' ); ?>>X-Forwarded-For</option>
								<option value="HTTP_CF_CONNECTING_IP" <?php selected( $s['proxy_header'], 'HTTP_CF_CONNECTING_IP' ); ?>>CF-Connecting-IP (Cloudflare)</option>
							</select>
						</td>
					</tr>
				</table>

				<h2><?php esc_html_e( 'Detection and phishing', 'l2s-login-monitor' ); ?></h2>
				<table class="form-table">
					<?php
					self::checkbox( $n, 'generic_login_errors', $s, __( 'Same error message for an unknown account and a wrong password', 'l2s-login-monitor' ) );
					self::checkbox( $n, 'block_author_scan', $s, __( 'Block username scanning with ?author=N', 'l2s-login-monitor' ) );
					self::checkbox( $n, 'hide_rest_users', $s, __( 'Hide the user list of the REST API from visitors', 'l2s-login-monitor' ) );
					?>
					<tr>
						<th><?php esc_html_e( 'XML-RPC', 'l2s-login-monitor' ); ?></th>
						<td>
							<select name="<?php echo esc_attr( $n ); ?>[xmlrpc]">
								<option value="no_multicall" <?php selected( $s['xmlrpc'], 'no_multicall' ); ?>><?php esc_html_e( 'Enabled, without system.multicall (recommended)', 'l2s-login-monitor' ); ?></option>
								<option value="off" <?php selected( $s['xmlrpc'], 'off' ); ?>><?php esc_html_e( 'Disabled', 'l2s-login-monitor' ); ?></option>
								<option value="on" <?php selected( $s['xmlrpc'], 'on' ); ?>><?php esc_html_e( 'Fully enabled', 'l2s-login-monitor' ); ?></option>
							</select>
							<p class="description"><?php esc_html_e( 'Jetpack and the WordPress mobile app may need XML-RPC.', 'l2s-login-monitor' ); ?></p>
						</td>
					</tr>
					<?php
					self::textarea( $n, 'trusted_redirect_hosts', implode( "\n", (array) $s['trusted_redirect_hosts'] ), __( 'Trusted redirect domains', 'l2s-login-monitor' ), __( 'After login or logout, redirects are accepted only to this site and to these domains (one per line).', 'l2s-login-monitor' ) );
					self::number( $n, 'risk_warning', $s, __( 'Risk score: warning from', 'l2s-login-monitor' ) );
					self::number( $n, 'risk_suspect', $s, __( 'Risk score: suspicious from', 'l2s-login-monitor' ) );
					self::textarea( $n, 'anonymizer_ranges', implode( "\n", (array) $s['anonymizer_ranges'] ), __( 'Anonymizing networks', 'l2s-login-monitor' ), __( 'VPN, Tor or hosting ranges, one IP or CIDR range per line. A login from these addresses raises the risk score; it is not blocked.', 'l2s-login-monitor' ) );
					?>
				</table>

				<h2><?php esc_html_e( 'Sessions', 'l2s-login-monitor' ); ?></h2>
				<table class="form-table">
					<?php
					self::checkbox( $n, 'session_protection', $s, __( 'Close a session when its cookie is used from another browser and another network', 'l2s-login-monitor' ) );
					self::checkbox( $n, 'session_strict_ip', $s, __( 'Strict mode: also close a session when only the network changes (may log out mobile users)', 'l2s-login-monitor' ) );
					?>
				</table>

				<h2><?php esc_html_e( 'L2S Login OTP 2FA', 'l2s-login-monitor' ); ?></h2>
				<table class="form-table">
					<tr>
						<th><?php esc_html_e( 'Status', 'l2s-login-monitor' ); ?></th>
						<td>
							<?php
							if ( L2SLM_OTP2FA_Bridge::active() ) {
								esc_html_e( 'Active: verification results are logged and a code can be required on a risky login.', 'l2s-login-monitor' );
							} else {
								esc_html_e( 'Not installed. These settings apply once L2S Login OTP 2FA is active.', 'l2s-login-monitor' );
								echo ' <a href="https://wordpress.org/plugins/l2s-login-otp-2fa/">wordpress.org/plugins/l2s-login-otp-2fa</a>';
							}
							?>
						</td>
					</tr>
					<?php
					self::checkbox( $n, 'otp_on_risk', $s, __( 'Ask L2S Login OTP 2FA for a code when a login is risky', 'l2s-login-monitor' ) );
					self::number( $n, 'otp_risk_threshold', $s, __( 'Ask L2S Login OTP 2FA for a code from score', 'l2s-login-monitor' ), __( 'From 1 to 100. Only adds a verification step: a login is never blocked on its score alone.', 'l2s-login-monitor' ) );
					?>
				</table>

				<h2><?php esc_html_e( 'Alerts', 'l2s-login-monitor' ); ?></h2>
				<table class="form-table">
					<tr>
						<th><?php esc_html_e( 'Alert e-mail', 'l2s-login-monitor' ); ?></th>
						<td><input type="email" class="regular-text" name="<?php echo esc_attr( $n ); ?>[alert_email]" value="<?php echo esc_attr( $s['alert_email'] ); ?>" placeholder="<?php echo esc_attr( get_option( 'admin_email' ) ); ?>"></td>
					</tr>
					<?php
					self::checkbox( $n, 'alert_on_block', $s, __( 'Alert when an attack is detected', 'l2s-login-monitor' ) );
					self::checkbox( $n, 'alert_on_suspect', $s, __( 'Alert on a suspicious successful login', 'l2s-login-monitor' ) );
					self::checkbox( $n, 'alert_on_new_admin', $s, __( 'Alert when an administrator account is created or promoted', 'l2s-login-monitor' ) );
					self::checkbox( $n, 'notify_user_on_close', $s, __( 'Tell a user by e-mail when someone else closes their session', 'l2s-login-monitor' ) );
					self::checkbox( $n, 'notify_new_device', $s, __( 'Tell a user by e-mail about a login from a new device, with a "this was not me" link', 'l2s-login-monitor' ) );
					self::checkbox( $n, 'notify_password_reset', $s, __( 'Tell a user by e-mail when their password was reset, with a "this was not me" link', 'l2s-login-monitor' ) );
					?>
				</table>

				<h2><?php esc_html_e( 'Log and privacy', 'l2s-login-monitor' ); ?></h2>
				<table class="form-table">
					<?php
					self::number(
						$n,
						'retention_days',
						array( 'retention_days' => L2SLM_Settings::retention_days() ),
						__( 'Keep the log (days)', 'l2s-login-monitor' ),
						sprintf(
							/* translators: %d: maximum number of days. */
							__( 'From 7 to %d days. Older lines are deleted every day.', 'l2s-login-monitor' ),
							L2SLM_Settings::retention_max()
						)
					);
					self::checkbox( $n, 'anonymize_ip', $s, __( 'Anonymize IP addresses in the log (last part hidden)', 'l2s-login-monitor' ) );
					self::checkbox( $n, 'keep_data', $s, __( 'Keep the data when the plugin is deleted', 'l2s-login-monitor' ) );
					?>
				</table>

				<?php submit_button(); ?>
			</form>
			<p class="description"><?php esc_html_e( 'Emergency: add define( \'L2SLM_DISABLE\', true ); to wp-config.php to turn L2S Login Monitor off.', 'l2s-login-monitor' ); ?></p>
		</div>
		<?php
	}

	private static function number( $n, $key, $s, $label, $help = '' ) {
		printf(
			'<tr><th><label for="l2slm-%1$s">%2$s</label></th><td><input type="number" class="small-text" id="l2slm-%1$s" name="%3$s[%1$s]" value="%4$s">%5$s</td></tr>',
			esc_attr( $key ),
			esc_html( $label ),
			esc_attr( $n ),
			esc_attr( (string) $s[ $key ] ),
			$help ? '<p class="description">' . esc_html( $help ) . '</p>' : ''
		);
	}

	private static function checkbox( $n, $key, $s, $label ) {
		printf(
			'<tr><th></th><td><label><input type="checkbox" name="%1$s[%2$s]" value="1" %3$s> %4$s</label></td></tr>',
			esc_attr( $n ),
			esc_attr( $key ),
			checked( ! empty( $s[ $key ] ), true, false ),
			esc_html( $label )
		);
	}

	private static function textarea( $n, $key, $value, $label, $help = '' ) {
		printf(
			'<tr><th><label for="l2slm-%1$s">%2$s</label></th><td><textarea rows="4" class="large-text code" id="l2slm-%1$s" name="%3$s[%1$s]">%4$s</textarea>%5$s</td></tr>',
			esc_attr( $key ),
			esc_html( $label ),
			esc_attr( $n ),
			esc_textarea( $value ),
			$help ? '<p class="description">' . esc_html( $help ) . '</p>' : ''
		);
	}
}
