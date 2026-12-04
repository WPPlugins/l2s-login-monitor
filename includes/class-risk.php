<?php
/**
 * Risk score (sections 3.2 and 3.7). Pure calculation, no database access: easy to unit test.
 *
 * Rule: inside one category only the strongest signal counts (a single change of context,
 * such as a new country seen through a VPN, is not counted twice). The category maxima are
 * added, multiplied for elevated roles, then capped at 100. Every triggered signal is
 * returned with its weight so each decision stays explainable.
 *
 * @package L2SLM
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class L2SLM_Risk {

	const MAX = 100;

	/**
	 * Starting weights and categories. Experimental values, to be tuned after tests.
	 */
	public static function signal_definitions() {
		$defs = array(
			'new_device'         => array(
				'category' => 'device',
				'weight'   => 20,
			),
			'new_country'        => array(
				'category' => 'location',
				'weight'   => 25,
			),
			'impossible_travel'  => array(
				'category' => 'location',
				'weight'   => 40,
			),
			'simultaneous'       => array(
				'category' => 'location',
				'weight'   => 30,
			),
			'anonymizer'         => array(
				'category' => 'network',
				'weight'   => 20,
			),
			'ip_failed_before'   => array(
				'category' => 'behavior',
				'weight'   => 25,
			),
			'success_after_fail' => array(
				'category' => 'behavior',
				'weight'   => 35,
			),
			'unusual_hour'       => array(
				'category' => 'time',
				'weight'   => 10,
			),
		);

		/**
		 * Filters weights and categories (Pro: adjustable weights).
		 *
		 * @param array $defs Signal definitions.
		 */
		return apply_filters( 'l2slm_signal_definitions', $defs );
	}

	public static function elevated_multiplier() {
		return (float) apply_filters( 'l2slm_elevated_multiplier', 1.3 );
	}

	/**
	 * @param string[] $signals  Names of the triggered signals.
	 * @param bool     $elevated True for administrators and editors.
	 * @return array{score:int,signals:array,level:string}
	 */
	public static function score( array $signals, $elevated = false ) {
		$defs     = self::signal_definitions();
		$best     = array(); // category => weight.
		$detailed = array(); // name => weight, as logged.

		foreach ( array_unique( $signals ) as $name ) {
			if ( ! isset( $defs[ $name ] ) ) {
				continue;
			}
			$weight            = (int) $defs[ $name ]['weight'];
			$category          = (string) $defs[ $name ]['category'];
			$detailed[ $name ] = $weight;
			if ( ! isset( $best[ $category ] ) || $weight > $best[ $category ] ) {
				$best[ $category ] = $weight;
			}
		}

		$sum = array_sum( $best );
		if ( $elevated && $sum > 0 ) {
			$detailed['elevated_role'] = 'x' . self::elevated_multiplier();
			$sum                       = $sum * self::elevated_multiplier();
		}
		$score = (int) min( self::MAX, round( $sum ) );

		return array(
			'score'   => $score,
			'signals' => $detailed,
			'level'   => self::level( $score ),
		);
	}

	/** normal | warning | suspect, with the thresholds of the settings. */
	public static function level( $score ) {
		if ( $score >= (int) L2SLM_Settings::get( 'risk_suspect' ) ) {
			return 'suspect';
		}
		if ( $score >= (int) L2SLM_Settings::get( 'risk_warning' ) ) {
			return 'warning';
		}
		return 'normal';
	}

	public static function is_elevated( $user ) {
		if ( ! $user instanceof WP_User ) {
			return false;
		}
		return (bool) array_intersect( array( 'administrator', 'editor' ), (array) $user->roles ) || is_super_admin( $user->ID );
	}
}
