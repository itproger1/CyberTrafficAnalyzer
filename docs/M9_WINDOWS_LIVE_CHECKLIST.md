# M9 · Шаг 6 — ручная проверка живого захвата на Windows с Npcap

Назначение: проверить `WindowsLiveSource` на реальной машине с Npcap.
Юнит-тесты (шаг 6 §4) работают с фиктивными сокетами и реального захвата не
доказывают; этот чеклист — единственная проверка подлинности live-пути.

**Машина разработки Npcap НЕ имеет** (`conf.use_pcap == False`), поэтому
пункты 2–8 на ней непроходимы. Ничего не устанавливайте и не меняйте
системные настройки без отдельного решения заказчика — чеклист рассчитан на
машину, где Npcap уже установлен.

Все команды — из корня проекта, PowerShell или cmd. Код ниже выполняется
через `.venv\Scripts\python.exe -c "..."` либо интерактивной сессией
`.venv\Scripts\python.exe` (перед импортом пакета выполните
`import sys; sys.path.insert(0, "src")`).

---

## 1. Подготовка и окружение

- [ ] Windows 10/11, Python 3.11.9 из `.venv`, scapy 2.6.1
      (`.venv\Scripts\python.exe -m pip show scapy`).
- [ ] Npcap установлен; галочка **«WinPcap API-compatible Mode»** включена
      при установке (иначе scapy не строит классы libpcap).
- [ ] Проверка виден ли Npcap scapy:

      from scapy.config import conf
      print(conf.use_pcap)   # должно быть True

- [ ] Проверка загрузки winpcapy (статистика драйвера):

      from cybertraffic_analyzer.infrastructure.capture.live_source_windows import (
          _driver_stats_supported,
      )
      print(_driver_stats_supported())   # должно быть True

## 2. Обнаружение интерфейсов

- [ ] Перечисление без привилегий администратора работает:

      from cybertraffic_analyzer.infrastructure.capture.live_source_windows import (
          available_interfaces,
      )
      for iface in available_interfaces():
          print(iface.id, "|", iface.name, "|", iface.description)
          print("   up:", iface.is_up, "loopback:", iface.is_loopback, iface.addresses)

- [ ] В списке есть реальный адаптер (Ethernet/Wi‑Fi) и петлевой
      `Loopback Pseudo-Interface 1` с `127.0.0.1`.
- [ ] `is_loopback is True` только у петлевого; у активного адаптера
      `is_up is True`; IP-адреса без `%` (зона видимости отфильтрована).
- [ ] Идентификаторы — GUID платформы (`network_name`), список отсортирован.

## 3. Выбор интерфейса и открытие

- [ ] Взять `network_name` реального адаптера из пункта 2 и открыть захват
      **от имени администратора**:

      from cybertraffic_analyzer.infrastructure.capture.live_source_windows import (
          WindowsLiveSource,
      )
      source = WindowsLiveSource("<network_name из пункта 2>")
      print(source.capabilities())   # kind=LIVE, reports_driver_drops=True
      meta = source.open()
      print(meta)

- [ ] `capabilities()` доступен **до** `open()`; `reports_driver_drops=True`
      (с Npcap) и `supports_pacing=False`.
- [ ] Метаданные: `kind=LIVE`, `source_ref` = имя устройства,
      `link_layer=ethernet` (или `loopback` для петлевого), файловые поля
      пусты (`file_name=""`, `file_bytes=0`, `file_sha256=""`).
- [ ] Повторный `open()` без `close()` → `CaptureError` («уже открыт»).

## 4. Реальные кадры: чтение партиями

- [ ] Создать трафик (например, `ping -t 8.8.8.8` во втором окне) и читать:

      batch = source.read_batch(max_frames=20, timeout_s=5.0)
      print(len(batch.frames), batch.eof)
      for frame in batch.frames:
          print(frame.seq, frame.captured_at_us, frame.link_layer,
                len(frame.payload), frame.truncated)

- [ ] Кадры приходят (`len(frames) > 0`), `eof is False` — всегда.
- [ ] Номера `seq` начинаются с 0 и строго возрастают; при нескольких
      последовательных `read_batch` нумерация продолжается, а не сбрасывается.
- [ ] `captured_at_us` — микросекунды UNIX: деление на 1 000 000 даёт
      текущее время (`datetime.fromtimestamp(frame.captured_at_us / 1e6)`).
- [ ] `len(payload)` совпадает с длиной кадра в Wireshark для того же пакета
      (для Ethernet-адаптера — включая 14-байтный заголовок канала).
- [ ] `truncated is False` у всех кадров (см. известное ограничение §11
    отчёта: scapy 2.6.1 не отдаёт caplen для live).
- [ ] При отсутствии трафика `read_batch` возвращает **пустую** партию по
    истечении `timeout_s` — без исключения; замерить, что ожидание не
    превышает `timeout_s` более чем на ~0,2 с.
- [ ] `max_frames` соблюдается строго: при активном трафике партия никогда
      не больше запрошенного.

## 5. Статистика и раздельный учёт потерь

- [ ] После чтения:

      stats = source.statistics()
      print(stats)

- [ ] `frames_received` равно числу реально переданных кадров (сумма по
      всем партиям) — не суммы «принято+отброшено».
- [ ] `frames_dropped_driver` — значение `ps_drop` драйвера (обычно 0 при
      слабом трафике); растёт при намеренной перегрузке (например,
      `hping3`-подобный flood или `ping -l 65500 -t` — по возможности).
- [ ] `frames_dropped_queue == 0` и `decode_errors == 0` — на шаге 6 всегда
      (очередь приложения — M10, декодер считает вызывающая сторона).
- [ ] Счётчик потерь монотонен: повторный `statistics()` не меньше прежнего.

## 6. Остановка и закрытие

- [ ] Запустить чтение в ожидающем режиме (трафик выключен, `timeout_s=30`)
      из рабочего потока и вызвать `close()` из основного: ожидающий
      `read_batch` обязан вернуться **без исключения** пустой партицией
      много быстрее `timeout_s` (внутренний таймаут scapy — 100 мс).
- [ ] `close()` идемпотенен: повторный вызов — без исключения; сокет
      закрыт один раз.
- [ ] После `close()` `statistics()` возвращает последние достоверные
      значения (драйвер уже не опрашивается).
- [ ] После `close()` `read_batch` → `CaptureError` («не открыт»);
      повторное `open()` работает, нумерация `seq` начинается с 0.

## 7. Отказ привилегий (без администратора)

- [ ] Удалить Npcap-права, запустив Python **обычным** пользователем на
      системе, где Npcap установлен с галочкой «Restrict Npcap driver's
      access to Administrators only»:

      WindowsLiveSource("<адаптер>").open()

- [ ] Ожидается `PlatformCapabilityError` с русским текстом про запуск от
      имени администратора — не `OSError` и не «тихий» пустой захват.
- [ ] Исходный объект при этом не «полуоткрыт»: `read_batch` после отказа →
      `CaptureError` («не открыт»), повторный `open()` не требует `close()`.

## 8. Отсутствие Npcap (регрессия машины разработки)

- [ ] На машине без Npcap: `available_interfaces()` работает (перечисление
      через реестр; у всех `is_up=False` — ограничение scapy без libpcap);
      `capabilities().reports_driver_drops is False`; `open()` →
      `PlatformCapabilityError` с инструкцией установить Npcap
      (https://npcap.com).
- [ ] Пункт воспроизводится на машине разработки — единственная проверка
      шага 6, проходимая без Npcap.

---

Отметить дату, версию Npcap и вывод `conf.use_pcap` под чеклистом после
прохождения. Провал любого пункта — дефект шага 6, а не «особенность среды».
