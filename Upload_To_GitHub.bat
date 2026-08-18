@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo === GitHub: загрузка pe-asm-decoder-ru ===
echo.
gh auth status >nul 2>&1
if errorlevel 1 (
    echo Сначала войдите в GitHub:
    gh auth login -h github.com -p https -w
)
echo.
echo Создаю репозиторий и загружаю код...
gh repo create pe-asm-decoder-ru --public --description "PE/DLL viewer and editor with Russian ASM explanations" --source=. --remote=origin --push
if errorlevel 1 (
    echo.
    echo Если репозиторий уже есть, выполните:
    echo   git remote add origin https://github.com/JoLiKs/pe-asm-decoder-ru.git
    echo   git push -u origin main
    pause
    exit /b 1
)
echo.
echo Готово! Репозиторий: https://github.com/JoLiKs/pe-asm-decoder-ru
pause
