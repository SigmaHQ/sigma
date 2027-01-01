import os
import unittest

import yaml


RULE_PATH = os.path.join(
    os.path.dirname(os.path.realpath(__file__)),
    '..',
    'rules',
    'application',
    'github',
    'audit',
    'github_push_protection_disabled.yml',
)


def rule_actions():
    with open(RULE_PATH) as f:
        rule = yaml.safe_load(f)
    return rule['detection']['selection']['action']


class TestGithubPushProtectionDisabledRule(unittest.TestCase):
    def test_repository_level_disable_is_covered(self):
        # GitHub logs this action when push protection is switched
        # off for a single repository. The rule description already
        # says repositories are covered, so it must match.
        self.assertIn(
            'repository_secret_scanning_push_protection.disable',
            rule_actions(),
        )

    def test_org_and_enterprise_disable_still_covered(self):
        actions = rule_actions()
        self.assertIn('org.secret_scanning_push_protection_disable', actions)
        self.assertIn(
            'business_secret_scanning_push_protection.disable', actions
        )

    def test_enable_actions_are_not_flagged(self):
        actions = rule_actions()
        self.assertNotIn(
            'repository_secret_scanning_push_protection.enable', actions
        )
        self.assertNotIn('org.secret_scanning_push_protection_enable', actions)


if __name__ == '__main__':
    unittest.main()
