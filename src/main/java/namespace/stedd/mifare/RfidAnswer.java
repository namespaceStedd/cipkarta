package namespace.stedd.mifare;

import namespace.stedd.data.type.ExoByte;

/**
 * Перечисление завершений команды.
 * @author Namespace Stedd
 */
public enum RfidAnswer {
    MI_OK((byte) 0x00,"Операция выполнена успешно"),
    MI_NOTAGERR((byte) 0xff,"Карта не отвечает"),
    MI_CRCERR((byte) 0xfe,"Контрольная сумма неверна"),
    MI_AUTHERR((byte) 0xfc,"Неверное значение ключа"),
    MI_PARITYERR((byte) 0xfb,"Ошибка четности"),
    MI_CODEERR((byte) 0xfa,"Неверный код завершения"),
    MI_PROTOCOLERR((byte) 0xf9,"Ошибка в протоколе"),
    MI_SERNRERR((byte) 0xf8,"Неверный байт целостности UID"),
    MI_KEYERR((byte) 0xf7,"Ошибка в процессе загрузки ключей"),
    MI_NOTAUTHERR((byte) 0xf6,"Сектор не аутентифицирован"),
    MI_BITCOUNTERR((byte) 0xf5,"Неверное количество принятых битов"),
    MI_BYTECOUNTERR((byte) 0xf4,"Неверное количество принятых байтов"),
    MI_WRITEERR((byte) 0xf1,"Ошибка записи данных"),
    MI_INCRERR((byte) 0xf0,"Ошибка инкремента"),
    MI_DECRERR((byte) 0xef,"Ошибка декремента"),
    MI_READERR((byte) 0xee,"Ошибка чтения данных"),
    MI_OVFLERR((byte) 0xed,"Переполнение буфера обмена"),
    MI_FRAMINGERR((byte) 0xeb,"Неверные старт/стоповые условия"),
    MI_UNKNOWN_COMMAND((byte) 0xe9,"Неизвестная операция"),
    MI_COLLERR((byte) 0xe8,"Коллизия"),
    MI_RESETERR((byte) 0xe7,"Ошибка сброса считывателя"),
    MI_INTERFACEERR((byte) 0xe6,"Ошибка инициализации считывателя"),
    MI_NOBITWISEANTICOLL((byte) 0xe4,"Ошибка побитовой антиколлизии"),
    MI_CODINGERR((byte) 0xe1,"Неверное кодирование подтверждения"),
    UEM_HARD_IS_ABSENT((byte) 0xd8,"Отсутствует необходимый компонент"),
    UEM_UNKNOWN_CMD((byte) 0xd7,"Неизвестная команда"),
    UEM_CMD_NOT_SUPPORTED((byte) 0xd6,"Данной версией команда не поддерживается"),
    UEM_MFRC_WRONG_MODE((byte) 0xd5,"Требуется установить другой режим"),
    UEM_WRONG_CRYPTO_MODE((byte) 0xd4,"Сбой синхронизации режимов"),
    UEM_FLASH_ERASING_REQUIRED((byte) 0xd3,"Требуется очистка flash-памяти считывателя"),
    UEM_KEY_IS_ABSENT((byte) 0xd2,"Ключ отсутствует во flash"),
    UEM_TRANSCEIVER_FAILED((byte) 0xd1,"Приемопередатчик неисправен"),
    UEM_ICODE_STACK_OVERFLOW((byte) 0xd0,"Переполнение стека идентификаторов"),
    UEM_HALTB_ERR((byte) 0xcf,"Карта В не перешла в режим HALT"),
    UEM_FLASH_OPERATING_ERROR((byte) 0xce,"Ошибка работы флеш-памяти"),
    MI_INTERNAL_CALL_ERR((byte) 0xcd,"Ошибка внутреннего вызова"),
    MI_CASCLEVEX((byte) 0xcc,"Ошибка 10-байтового UID"),
    MI_BAUDRATE_NOT_SUPPORTED((byte) 0xca,"Данная скорость обмена не поддерживается"),
    UEM_SAM_TIMEOUT((byte) 0xc9,"Превышение времени ожидания ответа"),
    UEM_SAM_APDU_ERR((byte) 0xc8,"Ошибка формата APDU"),
    UEM_SAM_INVALID_CARD_MAC((byte) 0xc7,"Неверный MAC карты"),
    UEM_SAM_AUTHENTICATION_ERR((byte) 0xc6,"Ошибка аутентификации"),
    UEM_SAM_BYTECOUNTERR((byte) 0xc5,"Неверное число принятых байт"),
    MI_WRONG_PARAMETER_VALUE((byte) 0xc4,"Недопустимое значение параметра"),
    MI_MIFARE_ERR_NAK_F((byte) 0xbf,"Внутренняя ошибка Mifare Classic NAK F"),
    MI_MIFARE_ERR_NAK_E((byte) 0xbe,"Внутренняя ошибка Mifare Classic NAK E"),
    MI_MIFARE_ERR_NAK_D((byte) 0xbd,"Внутренняя ошибка Mifare Classic NAK D"),
    MI_MIFARE_ERR_NAK_C((byte) 0xbc,"Внутренняя ошибка Mifare Classic NAK C"),
    MI_MIFARE_ERR_NAK_B((byte) 0xbb,"Внутренняя ошибка Mifare Classic NAK B"),
    MI_MIFARE_ERR_NAK_A((byte) 0xba,"Внутренняя ошибка Mifare Classic NAK A"),
    MI_MIFARE_ERR_NAK_9((byte) 0xb9,"Внутренняя ошибка Mifare Classic NAK 9"),
    MI_MIFARE_ERR_NAK_8((byte) 0xb8,"Внутренняя ошибка Mifare Classic NAK 8"),
    MI_MIFARE_ERR_NAK_7((byte) 0xb7,"Внутренняя ошибка Mifare Classic NAK 7"),
    MI_MIFARE_ERR_NAK_6((byte) 0xb6,"Внутренняя ошибка Mifare Classic NAK 6"),
    MI_MIFARE_ERR_NAK_5((byte) 0xb5,"Внутренняя ошибка Mifare Classic NAK 5"),
    MI_MIFARE_ERR_NAK_4((byte) 0xb4,"Внутренняя ошибка Mifare Classic NAK 4"),
    MI_MIFARE_ERR_NAK_3((byte) 0xb3,"Внутренняя ошибка Mifare Classic NAK 3"),
    MI_MIFARE_ERR_NAK_2((byte) 0xb2,"Внутренняя ошибка Mifare Classic NAK 2"),
    MI_MIFARE_ERR_NAK_1((byte) 0xb1,"Внутренняя ошибка Mifare Classic NAK 1"),
    MI_MIFARE_ERR_NAK_0((byte) 0xb0,"Внутренняя ошибка Mifare Classic NAK 0"),
    MI_MFP_GENERAL_MANIPULATE_ERR((byte) 0xaf,"Общая ошибка работы с картой"),
    MI_MFP_INVALID_CARD_MAC((byte) 0xae,"Неверный MAC в ответе карты"),
    MI_MFP_EV1_FUNC_NOT_SUPPORTED((byte) 0xad,"Функция EV1 не поддерживается"),
    MI_MFP_LENGTH_ERROR((byte) 0xac,"Неверно задана длина"),
    MI_MFP_NO_STATE_FOR_COMMAND((byte) 0xab,"Для текущего состояния карты данная команда не допустима"),
    MI_MFP_NOT_EXISTING_BLOCK((byte) 0xaa,"Блок с указанным номером не существует"),
    MI_MFP_INVALID_BLOCK_NUMBER((byte) 0xa9,"Неверно указан номер блока, попытка аутентификации карты в режиме SL0"),
    MI_MFP_INVALID_MAC((byte) 0xa8,"MAC в запросе не верен"),
    MI_MFP_COMMAND_OVERFLOW((byte) 0xa7,"Слишком много операций записи или чтения за текущую сессию или транзакцию"),
    MI_MFP_AUTHENTICATION_ERR((byte) 0xa6,"Не выполнены условия доступа. Требуемый блок не существует. Запрошена операция над блоком-значением, но указанный блок таковым не является"),
    MI_MFP_EV1_TMAC_ERR((byte) 0xa5,"Ошибка с TMAC"),
    MI_NY_IMPLEMENTED((byte) 0x9c,"Неизвестная ошибка"),
    MI_INVALID_CRC16((byte) 0x9b,"Неверный код CRC16"),
    MI_RECBUF_OVERFLOW((byte) 0x90,"Переполнение буфера приемника"),
    INTERNAL_RD_LIB_ERR((byte) 0x85,"Внутренняя ошибка библиотеки считывателя"),
    MI_VALERR((byte) 0x84,"Неверный формат блока VALUE"),
    UEM_UNSUPPORTED_PARAMETER((byte) 0x83,"Параметр не поддерживается"),
    UEM_CHAINING_NOT_COMPLETE((byte) 0x82,"Цепочка приема не завершена"),
    UEM_TEMPERATURE_ERROR((byte) 0x81,"Перегрев микросхемы считывателя"),
    UEM_UNKNOWN_ERROR((byte) 0x80,"Неизвестная ошибка"),
    ;

    /**
     * Код завершения команды.
     */
    private final byte code;

    /**
     * Описание завершения команды.
     */
    private final String description;

    /**
     * Создание завершения команды.
     * @author Namespace Stedd
     * @param code код завершения команды
     * @param description описание завершения команды
     */
    RfidAnswer(byte code, String description) {
        this.code = code;
        this.description = description;
    }

    /**
     * Получение кода завершения команды.
     * @author Namespace Stedd
     * @param code код завершения команды
     * @return завершение команды
     */
    public static RfidAnswer getByCode(byte code) {
        for (RfidAnswer rfidAnswer : RfidAnswer.values()) {
            if (rfidAnswer.code == code) {
                return rfidAnswer;
            }
        }
        return null;
    }

    /**
     * Получение кода завершения команды.
     * @author Namespace Stedd
     * @return код завершения команды
     */
    public byte getCode() {
        return this.code;
    }

    /**
     * Получение описания завершения команды.
     * @author Namespace Stedd
     * @return описание завершения команды
     */
    public String getDescription() {
        return this.description;
    }

    /**
     * Преобразование завершения команды в строку.
     * @author Namespace Stedd
     * @return строчное завершение команды
     */
    @Override
    public String toString() {
        return this.name() + ": " + this.description + " (" + ExoByte.bytesToHexString(this.code) + ')';
    }

}
