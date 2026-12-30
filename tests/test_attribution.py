"""Test contributor attribution against real, isolated Git histories."""
import pathlib
import subprocess
import sys
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "ci" / "check_attribution.py"


class AttributionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.repo = pathlib.Path(self.temp.name)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "heidrickla")
        self.git("config", "user.email", "owner@example.invalid")
        self.git("config", "commit.gpgsign", "false")
        self.commit("Initial commit")

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.repo, check=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def commit(self, message, *, author=None):
        args = ["commit", "--allow-empty", "-q", "-m", message]
        if author:
            args.extend(["--author", author])
        self.git(*args)

    def check(self):
        return subprocess.run([sys.executable, str(SCRIPT)], cwd=self.repo,
                              capture_output=True, text=True)

    def test_clean_owner_commit(self):
        self.assertEqual(self.check().returncode, 0)

    def test_external_attribution_before_and_after_merge(self):
        self.git("switch", "-c", "contribution")
        self.commit("Weather feature\n\nCo-authored-by: Assistant <noreply@anthropic.example>",
                    author="Contributor <external@example.invalid>")
        self.assertEqual(self.check().returncode, 0)
        self.git("switch", "main")
        self.git("merge", "--no-ff", "contribution", "-m", "Merge weather feature")
        self.assertEqual(self.check().returncode, 0)

    def test_external_squash_commit(self):
        # GitHub squash merges can preserve the contributor as author while
        # the maintainer performs the merge and adds a generated footer.
        self.commit("Squashed feature\n\nGenerated with Claude",
                    author="Contributor <external@example.invalid>")
        self.assertEqual(self.check().returncode, 0)

    def test_maintainer_attribution_fails(self):
        self.commit("Change\n\nGenerated with Claude")
        self.assertEqual(self.check().returncode, 1)

    def test_maintainer_alternate_display_name(self):
        self.commit("Change\n\nCo-authored-by: Example <bot@example.invalid>",
                    author="Alternate Name <owner@example.invalid>")
        self.assertEqual(self.check().returncode, 1)

    def test_contributor_with_similar_but_distinct_address(self):
        self.commit("External\n\nGenerated with Claude",
                    author="Contributor <other-owner@example.invalid>")
        self.assertEqual(self.check().returncode, 0)

    def test_git_error_does_not_pass(self):
        with tempfile.TemporaryDirectory() as empty:
            result = subprocess.run([sys.executable, str(SCRIPT)], cwd=empty,
                                    capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)


if __name__ == "__main__":
    unittest.main()
