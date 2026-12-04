<?php
/**
 * Active sessions screen (section 5, screen 3) and "My sessions" in the user profile (screen 8).
 *
 * Actions are links with a nonce (the profile screen is one big form, so no nested forms).
 *
 * @package L2SLM
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class L2SLM_Admin_Sessions {

	const PAGE     = 'l2s-login-monitor-sessions';
	const PER_PAGE = 50;

	public static function init() {
		add_action( 'admin_post_l2slm_close_session', array( __CLASS__, 'handle_close' ) );
		add_action( 'admin_post_l2slm_close_everyone', array( __CLASS__, 'handle_close_everyone' ) );
		add_action( 'show_user_profile', array( __CLASS__, 'profile_section' ) );
		add_action( 'edit_user_profile', array( __CLASS__, 'profile_section' ) );
		add_action( 'admin_notices', array( __CLASS__, 'notices' ) );
	}

	/**
	 * Link that closes sessions.
	 *
	 * @param int    $user_id User.
	 * @param string $which   A verifier, or "all".
	 * @param string $back    sessions | profile.
	 */
	public static function close_url( $user_id, $which, $back ) {
		$url = add_query_arg(
			array(
				'action' => 'l2slm_close_session',
				'user'   => (int) $user_id,
				'which'  => $which,
				'back'   => $back,
			),
			admin_url( 'admin-post.php' )
		);
		return wp_nonce_url( $url, 'l2slm_close_' . (int) $user_id . '_' . $which );
	}

	private static function confirm_attr( $message ) {
		return ' onclick="return confirm(\'' . esc_js( $message ) . '\');"';
	}

	/* ------------------------------------------------------------------ Screen */

	public static function page() {
		if ( ! current_user_can( L2SLM_Plugin::CAP_VIEW ) ) {
			return;
		}
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- read-only filters.
		$search = isset( $_GET['s'] ) ? sanitize_text_field( wp_unslash( $_GET['s'] ) ) : '';
		$paged  = isset( $_GET['paged'] ) ? max( 1, (int) $_GET['paged'] ) : 1;
		// phpcs:enable
		$all     = L2SLM_Sessions::all( $search );
		$total   = count( $all );
		$rows    = array_slice( $all, ( $paged - 1 ) * self::PER_PAGE, self::PER_PAGE );
		$me      = wp_get_current_user();
		$current = L2SLM_Sessions::current_verifier();
		$manage  = current_user_can( 'manage_options' );
		?>
		<div class="wrap l2s-login-monitor">
			<h1><?php esc_html_e( 'Active sessions', 'l2s-login-monitor' ); ?></h1>
			<p><?php esc_html_e( 'Closing a session logs the person out of that device at their next action. You cannot close the sessions of another administrator.', 'l2s-login-monitor' ); ?></p>

			<form method="get" class="l2slm-filters">
				<input type="hidden" name="page" value="<?php echo esc_attr( self::PAGE ); ?>">
				<input type="search" name="s" value="<?php echo esc_attr( $search ); ?>" placeholder="<?php esc_attr_e( 'User', 'l2s-login-monitor' ); ?>">
				<button class="button"><?php esc_html_e( 'Search', 'l2s-login-monitor' ); ?></button>
				<?php if ( $manage ) : ?>
					<a class="button" href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin-post.php?action=l2slm_close_everyone' ), 'l2slm_close_everyone' ) ); ?>"<?php echo self::confirm_attr( __( 'Close every session of the site except yours and those of other administrators?', 'l2s-login-monitor' ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped in confirm_attr(). ?>><?php esc_html_e( 'Close all sessions except mine', 'l2s-login-monitor' ); ?></a>
				<?php endif; ?>
			</form>

			<?php if ( ! $rows ) : ?>
				<p><?php esc_html_e( 'No active session.', 'l2s-login-monitor' ); ?></p>
			<?php else : ?>
				<table class="widefat striped l2slm-log">
					<thead><tr>
						<th><?php esc_html_e( 'User', 'l2s-login-monitor' ); ?></th>
						<th><?php esc_html_e( 'Role', 'l2s-login-monitor' ); ?></th>
						<th><?php esc_html_e( 'IP address', 'l2s-login-monitor' ); ?></th>
						<th><?php esc_html_e( 'Device', 'l2s-login-monitor' ); ?></th>
						<th><?php esc_html_e( 'Logged in', 'l2s-login-monitor' ); ?></th>
						<th><?php esc_html_e( 'Last activity', 'l2s-login-monitor' ); ?></th>
						<th><?php esc_html_e( 'Expires', 'l2s-login-monitor' ); ?></th>
						<th></th>
					</tr></thead>
					<tbody>
					<?php foreach ( $rows as $r ) : ?>
						<?php
						$user      = get_userdata( $r['user_id'] );
						$is_mine   = $r['user_id'] === $me->ID && $r['verifier'] === $current;
						$can_close = L2SLM_Sessions::can_close( $me, $r['user_id'] );
						?>
						<tr>
							<td>
								<?php echo esc_html( $user ? $user->user_login : '#' . $r['user_id'] ); ?>
								<?php if ( $is_mine ) : ?>
									<span class="l2slm-result is-success"><?php esc_html_e( 'Current session', 'l2s-login-monitor' ); ?></span>
								<?php endif; ?>
							</td>
							<td><?php echo esc_html( $user ? self::role_names( $user ) : '' ); ?></td>
							<td><code><?php echo esc_html( $r['ip'] ); ?></code><?php echo ( '' !== $r['last_ip'] && $r['last_ip'] !== $r['ip'] ) ? ' → <code>' . esc_html( $r['last_ip'] ) . '</code>' : ''; ?></td>
							<td title="<?php echo esc_attr( $r['ua'] ); ?>"><?php echo esc_html( $r['device'] ); ?></td>
							<td><?php echo esc_html( self::date( $r['login'] ) ); ?></td>
							<td><?php echo esc_html( self::ago( $r['last'] ) ); ?></td>
							<td><?php echo esc_html( self::date( $r['expiration'] ) ); ?></td>
							<td class="l2slm-actions">
								<?php if ( $is_mine ) : ?>
									–
								<?php elseif ( $can_close ) : ?>
									<a class="button button-small" href="<?php echo esc_url( self::close_url( $r['user_id'], $r['verifier'], 'sessions' ) ); ?>"<?php echo self::confirm_attr( __( 'Close this session?', 'l2s-login-monitor' ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>><?php esc_html_e( 'Close', 'l2s-login-monitor' ); ?></a>
									<a class="button button-small" href="<?php echo esc_url( self::close_url( $r['user_id'], 'all', 'sessions' ) ); ?>"<?php echo self::confirm_attr( __( 'Close all sessions of this user?', 'l2s-login-monitor' ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>><?php esc_html_e( 'Close all for this user', 'l2s-login-monitor' ); ?></a>
								<?php else : ?>
									<span class="description"><?php esc_html_e( 'Administrator: only they can close it', 'l2s-login-monitor' ); ?></span>
								<?php endif; ?>
							</td>
						</tr>
					<?php endforeach; ?>
					</tbody>
				</table>
				<?php
				$pages = (int) ceil( $total / self::PER_PAGE );
				if ( $pages > 1 ) {
					echo '<div class="tablenav"><div class="tablenav-pages">';
					echo wp_kses_post(
						paginate_links(
							array(
								'base'    => add_query_arg( 'paged', '%#%' ),
								'format'  => '',
								'current' => $paged,
								'total'   => $pages,
							)
						)
					);
					echo '</div></div>';
				}
				?>
			<?php endif; ?>
		</div>
		<?php
	}

	/* ------------------------------------------------------------------ Profile */

	/** "My sessions" in a profile: the user's own, or another user's for an administrator. */
	public static function profile_section( $user ) {
		if ( ! $user instanceof WP_User ) {
			return;
		}
		$me   = wp_get_current_user();
		$self = $me->ID === $user->ID;
		if ( ! $self && ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$rows      = L2SLM_Sessions::for_user( $user->ID );
		$current   = $self ? L2SLM_Sessions::current_verifier() : '';
		$can_close = L2SLM_Sessions::can_close( $me, $user->ID );
		?>
		<h2><?php echo $self ? esc_html__( 'My sessions', 'l2s-login-monitor' ) : esc_html__( 'Sessions of this user', 'l2s-login-monitor' ); ?></h2>
		<table class="form-table" role="presentation"><tr><td style="padding-left:0">
			<?php if ( ! $rows ) : ?>
				<p><?php esc_html_e( 'No active session.', 'l2s-login-monitor' ); ?></p>
			<?php else : ?>
				<table class="widefat striped" style="max-width:900px">
					<thead><tr>
						<th><?php esc_html_e( 'Device', 'l2s-login-monitor' ); ?></th>
						<th><?php esc_html_e( 'IP address', 'l2s-login-monitor' ); ?></th>
						<th><?php esc_html_e( 'Logged in', 'l2s-login-monitor' ); ?></th>
						<th><?php esc_html_e( 'Last activity', 'l2s-login-monitor' ); ?></th>
						<th></th>
					</tr></thead>
					<tbody>
					<?php foreach ( $rows as $r ) : ?>
						<tr>
							<td title="<?php echo esc_attr( $r['ua'] ); ?>"><?php echo esc_html( $r['device'] ); ?></td>
							<td><code><?php echo esc_html( '' !== $r['last_ip'] ? $r['last_ip'] : $r['ip'] ); ?></code></td>
							<td><?php echo esc_html( self::date( $r['login'] ) ); ?></td>
							<td><?php echo esc_html( self::ago( $r['last'] ) ); ?></td>
							<td>
								<?php if ( $r['verifier'] === $current ) : ?>
									<span class="l2slm-result is-success"><?php esc_html_e( 'This device', 'l2s-login-monitor' ); ?></span>
								<?php elseif ( $can_close ) : ?>
									<a class="button button-small" href="<?php echo esc_url( self::close_url( $user->ID, $r['verifier'], 'profile' ) ); ?>"<?php echo self::confirm_attr( __( 'Close this session?', 'l2s-login-monitor' ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>><?php esc_html_e( 'Close', 'l2s-login-monitor' ); ?></a>
								<?php endif; ?>
							</td>
						</tr>
					<?php endforeach; ?>
					</tbody>
				</table>
				<?php if ( ! $can_close ) : ?>
					<p class="description"><?php esc_html_e( 'You cannot close the sessions of another administrator.', 'l2s-login-monitor' ); ?></p>
				<?php endif; ?>
			<?php endif; ?>
		</td></tr></table>
		<?php
	}

	/* ------------------------------------------------------------------ Actions */

	public static function handle_close() {
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- checked just below with the exact action.
		$user_id = isset( $_GET['user'] ) ? (int) $_GET['user'] : 0;
		$which   = isset( $_GET['which'] ) ? sanitize_key( wp_unslash( $_GET['which'] ) ) : '';
		$back    = isset( $_GET['back'] ) && 'profile' === $_GET['back'] ? 'profile' : 'sessions';
		// phpcs:enable
		check_admin_referer( 'l2slm_close_' . $user_id . '_' . $which );

		$me = wp_get_current_user();
		if ( ! $user_id || '' === $which || ! L2SLM_Sessions::can_close( $me, $user_id ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'l2s-login-monitor' ), 403 );
		}

		$current = $me->ID === $user_id ? L2SLM_Sessions::current_verifier() : '';
		if ( 'all' !== $which && $which === $current ) {
			$closed = 0; // Never the current session of the actor.
		} else {
			$closed = L2SLM_Sessions::close( $user_id, 'all' === $which ? null : $which, $current, $me->user_login );
		}

		if ( 'profile' === $back ) {
			$url = $me->ID === $user_id ? admin_url( 'profile.php' ) : add_query_arg( 'user_id', $user_id, admin_url( 'user-edit.php' ) );
		} else {
			$url = admin_url( 'admin.php?page=' . self::PAGE );
		}
		wp_safe_redirect( add_query_arg( 'l2slm_closed', $closed, $url ) );
		exit;
	}

	/** Closes every session of the site, except the actor's current one and other administrators'. */
	public static function handle_close_everyone() {
		check_admin_referer( 'l2slm_close_everyone' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'l2s-login-monitor' ), 403 );
		}
		$me      = wp_get_current_user();
		$current = L2SLM_Sessions::current_verifier();
		$closed  = 0;
		$skipped = 0;
		$users   = array_unique( wp_list_pluck( L2SLM_Sessions::all(), 'user_id' ) );
		foreach ( $users as $user_id ) {
			if ( ! L2SLM_Sessions::can_close( $me, $user_id ) ) {
				$skipped += count( L2SLM_Sessions::for_user( $user_id ) );
				continue;
			}
			$closed += L2SLM_Sessions::close( $user_id, null, $user_id === $me->ID ? $current : '', $me->user_login );
		}
		wp_safe_redirect(
			add_query_arg(
				array(
					'l2slm_closed'  => $closed,
					'l2slm_skipped' => $skipped,
				),
				admin_url( 'admin.php?page=' . self::PAGE )
			)
		);
		exit;
	}

	public static function notices() {
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- display only.
		if ( ! isset( $_GET['l2slm_closed'] ) ) {
			return;
		}
		$closed  = (int) $_GET['l2slm_closed'];
		$skipped = isset( $_GET['l2slm_skipped'] ) ? (int) $_GET['l2slm_skipped'] : 0;
		// phpcs:enable
		$text = sprintf(
			/* translators: %d: number of sessions. */
			_n( '%d session closed.', '%d sessions closed.', $closed, 'l2s-login-monitor' ),
			$closed
		);
		if ( $skipped ) {
			$text .= ' ' . sprintf(
				/* translators: %d: number of sessions. */
				_n( '%d session of another administrator was kept.', '%d sessions of other administrators were kept.', $skipped, 'l2s-login-monitor' ),
				$skipped
			);
		}
		printf( '<div class="notice notice-success is-dismissible"><p>%s</p></div>', esc_html( $text ) );
	}

	/* ------------------------------------------------------------------ Helpers */

	private static function role_names( WP_User $user ) {
		$names = array();
		$roles = wp_roles()->get_names();
		foreach ( (array) $user->roles as $role ) {
			$names[] = isset( $roles[ $role ] ) ? translate_user_role( $roles[ $role ] ) : $role;
		}
		return implode( ', ', $names );
	}

	private static function date( $timestamp ) {
		return $timestamp ? wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $timestamp ) : '–';
	}

	private static function ago( $timestamp ) {
		if ( ! $timestamp ) {
			return '–';
		}
		return sprintf(
			/* translators: %s: time span, such as "5 mins". */
			__( '%s ago', 'l2s-login-monitor' ),
			human_time_diff( (int) $timestamp, time() )
		);
	}
}
