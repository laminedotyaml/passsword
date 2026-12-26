import argparse
import getpass
import sys

from passsword.evaluate import PasswordEvaluator
from passsword.generate import generate_password
from passsword.leaked import BreachCheckError, PwnedPasswordsChecker


def main():
    parser = argparse.ArgumentParser(
        prog="Passsword",
        description="Password tool",
        epilog="Thank you for using Passsword",
    )

    subparsers = parser.add_subparsers(
        dest="command", required=True, help="Sub-commands"
    )

    generate = subparsers.add_parser("generate", help="Generate password")

    generate.add_argument("-s", "--size", type=int, help="Size of password")

    generate.add_argument(
        "--no-uppercase",
        action="store_false",
        dest="uppercase",
        help="Exclude uppercase letters",
    )

    generate.add_argument(
        "--no-lowercase",
        action="store_false",
        dest="lowercase",
        help="Exclude lowercase letters",
    )

    generate.add_argument(
        "--no-number", action="store_false", dest="number", help="Exclude numbers"
    )

    generate.add_argument(
        "--no-symbol", action="store_false", dest="symbol", help="Exclude symbols"
    )

    check_parser = subparsers.add_parser("check", help="Check password")

    leaked = subparsers.add_parser(
        "leaked",
        help="Check if a password appeared in known data breaches (needs internet)",
        epilog="Only 5 characters of the hash leave the machine",
    )

    def handle_gp(args):
        words = {
            "uppercase": args.uppercase,
            "lowercase": args.lowercase,
            "number": args.number,
            "symbol": args.symbol,
        }

        if args.size is not None:
            words["size"] = args.size

        print(generate_password(**words))

    def handle_check(args):
        password = getpass.getpass("Password: ")
        evaluator = PasswordEvaluator()
        assessment = evaluator.evaluate(password)

        print(assessment.level.name)
        print(f"Entropy: {assessment.entropy:.1f} bits (estimated)")

        for reason in assessment.reasons:
            print(reason)

    def handle_leaked(args):
        password = getpass.getpass("Password: ")
        leak = PwnedPasswordsChecker()
        result = leak.check(password)

        if result.leaked:
            print(
                f"This password was appeared {result.count:,} times in known data breaches. do not use it."
            )
            sys.exit(2)
        print(
            "This password was not found in known data breaches. That does not prove it is safe."
        )

    generate.set_defaults(func=handle_gp)

    check_parser.set_defaults(func=handle_check)

    leaked.set_defaults(func=handle_leaked)

    args = parser.parse_args()

    try:
        args.func(args)
    except (ValueError, BreachCheckError) as e:
        print(f"[ERROR]: {e}", file=sys.stderr)
        sys.exit(1)
