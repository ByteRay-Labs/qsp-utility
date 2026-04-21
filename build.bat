@echo off
echo Installing dependencies...
pip install -r requirements.txt -r build-requirements.txt

echo Building standalone binary...
pyinstaller scanner.spec --clean

echo.
echo Done! Binary at: dist\falcon-scanner.exe
