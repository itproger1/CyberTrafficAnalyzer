"""Исключения доменного слоя приложения CyberTraffic Analyzer.

Модуль описывает иерархию ошибок предметной области. Они не зависят от
интерфейса пользователя и способов хранения данных, поэтому могут
подниматься сервисами домена и переводиться в сообщения presentation слоя.
"""


class DomainError(Exception):
    """Базовая ошибка доменного слоя."""


class UnsupportedValueTypeError(DomainError):
    """Недопустимый тип значения, переданного в сервис домена.

    Attributes:
        value: значение, которое не удалось обработать.
    """

    def __init__(self, value: object) -> None:
        """Сохраняет недопустимое значение и формирует сообщение.

        Args:
            value: значение, имеющее тип bool либо тип, отличный от int.
        """
        super().__init__(
            "Поддерживаются только целые числа, "
            f"получено значение {value!r} типа {type(value).__name__}"
        )
        self.value: object = value


class EmptyInputError(DomainError):
    """Пустой вход, для которого сервис не может построить результат."""


class InvalidDimensionError(DomainError):
    """Недопустимая размерность данных.

    Attributes:
        dimension: значение размерности, отклонённое проверкой.
        name: название размерности, используемое в сообщении.
    """

    def __init__(self, dimension: int, name: str = "размерность") -> None:
        """Сохраняет отклонённую размерность и формирует сообщение.

        Args:
            dimension: недопустимое значение размерности.
            name: название размерности для сообщения об ошибке.
        """
        super().__init__(f"Значение «{name}» должно быть положительным, получено {dimension}")
        self.dimension: int = dimension
        self.name: str = name


class SizeMismatchError(DomainError):
    """Несовпадение фактического количества элементов с ожидаемым.

    Attributes:
        expected: ожидаемое количество элементов.
        actual: фактическое количество элементов.
    """

    def __init__(self, expected: int, actual: int) -> None:
        """Сохраняет ожидаемое и фактическое размеры и формирует сообщение.

        Args:
            expected: ожидаемое количество элементов.
            actual: фактическое количество элементов.
        """
        super().__init__(f"Ожидалось {expected} элементов, получено {actual}")
        self.expected: int = expected
        self.actual: int = actual


class InvalidMatrixShapeError(DomainError):
    """Строки матрицы имеют разную длину.

    Attributes:
        row_index: индекс строки, нарушающей прямоугольную форму.
        expected: длина первой строки, принятая за эталон.
        actual: фактическая длина нарушающей строки.
    """

    def __init__(self, row_index: int, expected: int, actual: int) -> None:
        """Сохраняет данные о строке и формирует сообщение.

        Args:
            row_index: индекс строки с отличной от эталона длиной.
            expected: эталонная длина строки.
            actual: фактическая длина строки.
        """
        super().__init__(
            f"Строка с индексом {row_index} имеет длину {actual}, ожидалась длина {expected}"
        )
        self.row_index: int = row_index
        self.expected: int = expected
        self.actual: int = actual


class ExportError(DomainError):
    """Невозможность записать результат анализа в файл.

    Attributes:
        path: путь, по которому выполнялась запись.
        reason: причина, по которой запись не удалась.
    """

    def __init__(self, path: str, reason: str) -> None:
        """Сохраняет путь и причину отказа и формирует сообщение.

        Args:
            path: путь к файлу экспорта.
            reason: причина отказа в записи.
        """
        super().__init__(f"Не удалось экспортировать данные в файл {path}: {reason}")
        self.path: str = path
        self.reason: str = reason


class CaptureError(DomainError):
    """Рабочий отказ источника пакетов.

    Файл захвата утрачен или испорчен в процессе, устройство исчезло, права
    отозваны. Адаптеры поднимают эту ошибку, конвейер переводит сессию в
    состояние ``failed``.
    """


class PcapFormatError(DomainError):
    """Файл захвата не является корректным PCAP/PCAPNG или повреждён."""


class PlatformCapabilityError(DomainError):
    """Платформа не предоставляет заявленную возможность захвата.

    Npcap/libpcap не установлены, прав недостаточно, статистика драйвера
    недоступна.
    """


class InvalidCaptureStateError(DomainError):
    """Недопустимый переход состояния сессии захвата.

    Attributes:
        current: состояние, из которого запрошен переход.
        target: состояние-цель перехода.
    """

    def __init__(self, current: str, target: str) -> None:
        """Сохраняет границы перехода и формирует сообщение.

        Args:
            current: текущее состояние сессии.
            target: запрошенное целевое состояние.
        """
        super().__init__(f"Переход состояния сессии захвата {current} → {target} запрещён")
        self.current: str = current
        self.target: str = target


class FlowMismatchError(DomainError):
    """Пакет не принадлежит потоку, в который его пытаются применить.

    Признак дефекта кода агрегации, а не рабочих данных: агрегатор обязан
    маршрутизировать пакет по каноническому ключу сам.

    Attributes:
        flow_id: идентификатор потока-получателя.
        packet_seq: номер пакета, который не подошёл.
    """

    def __init__(self, flow_id: str, packet_seq: int) -> None:
        """Сохраняет поток и номер пакета и формирует сообщение.

        Args:
            flow_id: идентификатор потока, в который применялся пакет.
            packet_seq: номер пакета, не соответствующего ключу потока.
        """
        super().__init__(f"Пакет с номером {packet_seq} не соответствует ключу потока {flow_id}")
        self.flow_id: str = flow_id
        self.packet_seq: int = packet_seq


class InvalidEventStateError(DomainError):
    """Недопустимый переход статуса события безопасности.

    Статусы событий («new → acknowledged → closed») движутся только вперёд;
    обратный переход означал бы подделку аудиторного следа.

    Attributes:
        current: статус, из которого запрошен переход.
        target: запрошенный статус.
    """

    def __init__(self, current: str, target: str) -> None:
        """Сохраняет границы перехода и формирует сообщение.

        Args:
            current: текущий статус события.
            target: запрошенный целевой статус.
        """
        super().__init__(f"Переход статуса события безопасности {current} → {target} запрещён")
        self.current: str = current
        self.target: str = target
