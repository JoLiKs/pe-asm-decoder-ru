"""Heroes 3 / HotA 1.8 HD semantic database for assembly decoding."""

from __future__ import annotations

SECONDARY_SKILLS = {
    0: "Pathfinding / Путь",
    1: "Archery / Стрельба",
    2: "Logistics / Логистика",
    3: "Scouting / Разведка",
    4: "Diplomacy / Дипломатия",
    5: "Navigation / Навигация",
    6: "Leadership / Лидерство",
    7: "Wisdom / Мудрость",
    8: "Mysticism / Мистицизм",
    9: "Luck / Удача",
    10: "Ballistics / Баллистика",
    11: "Eagle Eye / Орлиный глаз",
    12: "Necromancy / Некромантия",
    13: "Estates / Поместья (золото/день)",
    14: "Fire Magic / Огонь",
    15: "Air Magic / Воздух",
    16: "Water Magic / Вода",
    17: "Earth Magic / Земля",
    18: "Scholar / Учёность",
    19: "Tactics / Тактика",
    20: "Artillery / Артиллерия",
    21: "Learning / Обучение (опыт)",
    22: "Offense / Нападение",
    23: "Armorer / Броня",
    24: "Intelligence / Интеллект (мана)",
    25: "Sorcery / Сопротивление магии",
    26: "Resistance / Сопротивление",
    27: "First Aid / Первая помощь",
}

PRIMARY_SKILLS = {
    0x39: "Атака героя",
    0x3A: "Защита героя",
    0x3B: "Сила магии",
    0x3C: "Знания",
    0x34: "Атака героя",
    0x35: "Защита героя",
    0x36: "Сила магии",
    0x37: "Знания",
}

HERO_FIELDS = {
    0x22: ("owner", "Владелец героя (ID игрока)"),
    0x48: ("flags", "Флаги героя (обновление UI, состояние)"),
    0x58: ("experience", "Опыт героя"),
    0x101: ("sec_skill_count", "Количество вторичных навыков"),
}

HERO_RANGES = [
    (0xC9, 0xE4, "sec_skill_level", "Уровень вторичного навыка"),
    (0xE5, 0x100, "sec_skill_pos", "Позиция вторичного навыка в списке UI"),
]

PLAYER_FIELDS = {
    0x9C: ("wood", "Дерево игрока"),
    0xA0: ("mercury", "Ртуть игрока"),
    0xA4: ("ore", "Руда игрока"),
    0xA8: ("sulfur", "Сера игрока"),
    0xAC: ("crystal", "Кристалл игрока"),
    0xB0: ("gems", "Самоцветы игрока"),
    0xB4: ("gold", "Золото игрока"),
}

GLOBAL_POINTERS = {
    0x698B70: ("current_hero", "Указатель на текущего героя"),
    0x699538: ("main", "Главная структура игры (Main)"),
    0x6992B8: ("adventure_manager", "Менеджер карты приключения"),
    0x6992D0: ("wnd_mgr", "Менеджер окон UI"),
    0x69CCFC: ("active_player", "Активный игрок"),
    0x67DCF0: ("sec_skill_names", "Таблица имён вторичных навыков"),
    0x697308: ("game_started", "Флаг «игра началась»"),
}

KNOWN_FUNCTIONS = {
    0x4DE7B2: "Клик по вторичному навыку в окне героя (показ/ForgetSkill hook)",
    0x4DD5B9: "Выход из обработчика окна героя",
    0x4E1CC0: "Обновление окна героя (RedrawHeroDlg)",
    0x4E24C0: "TakeSS — удалить/понизить вторичный навык героя",
    0x4E2610: "GetNthSS — получить ID навыка по номеру слота UI",
    0x4F6C00: "ShowMsgBox — игровое сообщение/диалог",
    0x449E96: "Клик по элементу UI экрана настройки карты",
    0x449ED5: "Return после клика UI настройки",
    0x4B51F0: "DrawDialogText — отрисовка текста диалога",
    0x559170: "Refresh UI HotA setup",
    0x5D3498: "HotA: открытие экрана настройки (Single Player)",
    0x5D3ABF: "HotA: строка сложности на setup",
    0x5D590D: "HotA: перед отрисовкой setup overlay",
    0x602930: "CreateButtonGroup — создание группы кнопок HD UI",
}

BLOCK_PURPOSE_HINTS = {
    "gold": "Начисление или списание золота игрока",
    "experience": "Изменение опыта героя",
    "sec_skill": "Работа с вторичным навыком героя",
    "primary_skill": "Изменение основной характеристики героя",
    "hero_ui": "Окно героя / обновление портрета и навыков",
    "player_res": "Ресурсы игрока (дерево, руда, золото...)",
    "setup_ui": "Экран настройки новой игры / выбор опций",
    "msgbox": "Показ игрового сообщения игроку",
    "hook": "Точка перехвата LoHook / patcher_x86",
    "owner_check": "Проверка, что герой принадлежит активному игроку",
    "skill_remove": "Удаление или забывание навыка",
    "skill_query": "Получение навыка по слоту / показ информации",
}

GAME_PROFILES = {
    "HotA 1.8 HD": {
        "exe": "h3hota HD.exe",
        "description": "Heroes 3 HotA 1.8 + HD Mod — runtime структуры из ForgetSkill и RE",
    },
    "Универсальный": {
        "exe": "",
        "description": "Общие x86 паттерны без привязки к игре",
    },
}
