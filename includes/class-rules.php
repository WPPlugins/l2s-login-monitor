<?php
/**
 * Rules engine (section 3.4). Turns findings into decisions. In observation mode, blocking
 * decisions are logged as "observe_*" and nothing is blocked.
 *
 * Built-in rules only for now. Custom "if ... then ..." rules belong to the Pro module and
 * plug in through the l2slm_decide_* filters.
 *
 * @package L2SLM
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class L2SLM_Rules {

	/**
	 * Decision after a failed login.
	 *
	 * @param string[] $reached Levels reached (ip_user, ip, user).
	 * @return array{rule:string,actions:string[]}
	 */
	public static function after_failure( array $reached ) {
		$decision = array(
			'rule'    => '',
			'actions' => array(),
		);

		if ( in_array( 'ip', $reached, true ) ) {
			$decision = array(
				'rule'    => 'limit_ip',
				'actions' => array( 'block_ip', 'alert' ),
			);
		} elseif ( in_array( 'ip_user', $reached, true ) ) {
			$decision = array(
				'rule'    => 'limit_ip_user',
				'actions' => array( 'block_ip_user' ),
			);
		}
		if ( in_array( 'user', $reached, true ) ) {
			// Distributed attack on one account: alert, never lock (section 3.7).
			$decision['rule']      = $decision['rule'] ? $decision['rule'] . '+limit_user' : 'limit_user';
			$decision['actions'][] = 'alert';
		}

		$decision['actions'] = array_values( array_unique( $decision['actions'] ) );
		return self::apply_mode( apply_filters( 'l2slm_decide_failure', $decision, $reached ) );
	}

	/**
	 * Decision after a successful login. No automatic block on the score alone (section 3.7).
	 *
	 * @param array $risk Result of L2SLM_Risk::score().
	 */
	public static function after_success( array $risk, WP_User $user ) {
		$decision = array(
			'rule'    => '',
			'actions' => array(),
		);
		if ( 'suspect' === $risk['level'] ) {
			// Asking for a code happens before the login ends, through L2S Login OTP 2FA
			// (L2SLM_OTP2FA_Bridge::require_otp); here the login is already complete.
			$decision = array(
				'rule'    => 'risk_suspect',
				'actions' => array( 'alert' ),
			);
		} elseif ( 'warning' === $risk['level'] ) {
			$decision = array(
				'rule'    => 'risk_warning',
				'actions' => array(),
			);
		}
		return apply_filters( 'l2slm_decide_success', $decision, $risk, $user );
	}

	/** Observation mode: blocking actions are only logged. */
	private static function apply_mode( array $decision ) {
		if ( L2SLM_Settings::is_blocking() ) {
			return $decision;
		}
		foreach ( $decision['actions'] as $i => $action ) {
			if ( 0 === strpos( $action, 'block_' ) ) {
				$decision['actions'][ $i ] = 'observe_' . $action;
			}
		}
		return $decision;
	}
}
