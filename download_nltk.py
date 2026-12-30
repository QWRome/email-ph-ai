"""Download the NLTK resources used by the application."""

import nltk

PACKAGES = [
    'punkt',
    'punkt_tab',
    'stopwords',
    'wordnet',
    'averaged_perceptron_tagger',
    'vader_lexicon',
    'omw-1.4',
    'words',
]


def main():
    failed = []
    print("Downloading NLTK data...")
    for package in PACKAGES:
        if nltk.download(package, quiet=True):
            print(f"  [+] {package}")
        else:
            failed.append(package)
            print(f"  [!] {package} failed")

    if failed:
        raise SystemExit(f"Failed to download NLTK packages: {', '.join(failed)}")

    print("Done. All NLTK data downloaded successfully.")


if __name__ == '__main__':
    main()
