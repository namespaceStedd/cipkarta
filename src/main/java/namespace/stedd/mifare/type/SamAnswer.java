package namespace.stedd.mifare.type;

import namespace.stedd.data.adapter.Notify;
import namespace.stedd.data.type.ExoByte;
import namespace.stedd.data.type.ExoCollection;
import namespace.stedd.mifare.RfidAnswer;

import java.util.Arrays;

import static namespace.stedd.mifare.type.SamAnswer.Type.*;

/**
 * Ответ при работе с SAM-модулем.
 * @author Namespace Stedd
 */
public class SamAnswer {

    /**
     * Код завершения команды.
     */
    private final RfidAnswer ack;

    /**
     * Код ответа от SAM-модуля.
     */
    private final Code code;

    /**
     * Дополнительный байт SW2, продублированный для случаев при существовании большого диапазона.
     */
    private final byte additionalSw2Byte;

    /**
     * Полезные данные, пришедшие в ответе.
     */
    private final byte[] data;

    /**
     * Создание ответа при работе с SAM-модулем.
     * @author Namespace Stedd
     * @param data все данные ответа
     * @param fillSw необходимость заполнения SW-кодов при их отсутствии по умолчанию
     */
    public SamAnswer(byte[] data, boolean fillSw) {
        // Вычисление нормальной минимальной длины
        int normalMinimalLength = fillSw ? 1 : 3;
        // Обработка случаев неполноты данных
        if (data.length < normalMinimalLength) {
            data = ExoCollection.leadToLength(normalMinimalLength, data);
        }
        // Определение кода завершения команды
        this.ack = RfidAnswer.getByCode(data[0]);
        // Определение кода ответа от SAM-модуля
        // noinspection SwitchStatementWithTooFewBranches
        this.code = fillSw ? switch (this.ack) {
            case MI_OK -> Code.OKSuccessfullyExecuted;
            default -> Code.NoInformationGiven;
        } : Code.getBySwCodes(data[1], data[2]);
        // Сохранение дополнительного байта SW2
        this.additionalSw2Byte = fillSw ? this.code.sw2 : data[2];
        // Определение полезных данных, пришедших в ответе
        this.data = Arrays.copyOfRange(data, normalMinimalLength, data.length);
    }

    /**
     * Создание ответа при работе с SAM-модулем.
     * @author Namespace Stedd
     * @param data все данные ответа
     * @return ответ при работе с SAM-модулем
     */
    public static SamAnswer of(byte[] data) {
        return of(data, false);
    }

    /**
     * Создание ответа при работе с SAM-модулем.
     * @author Namespace Stedd
     * @param data все данные ответа
     * @param fillSw необходимость заполнения SW-кодов при их отсутствии по умолчанию
     * @return ответ при работе с SAM-модулем
     */
    public static SamAnswer of(byte[] data, boolean fillSw) {
        return new SamAnswer(data, fillSw);
    }

    /**
     * Получение кода завершения команды.
     * @author Namespace Stedd
     * @return код завершения команды
     */
    public RfidAnswer getAck() {
        return this.ack;
    }

    /**
     * Получение статуса успешности выполнения команды.
     * @author Namespace Stedd
     * @return статус успешности выполнения команды
     */
    public boolean isOk() {
        return this.ack.equals(RfidAnswer.MI_OK);
    }

    /**
     * Получение кода ответа от SAM-модуля.
     * @author Namespace Stedd
     * @return код ответа от SAM-модуля
     */
    public Code getCode() {
        return this.code;
    }

    /**
     * Получение дополнительного байт SW2.
     * @author Namespace Stedd
     * @return дополнительный байт SW2
     */
    public byte getAdditionalSw2Byte() {
        return this.additionalSw2Byte;
    }

    /**
     * Получение полезных данных, пришедших в ответе.
     * @author Namespace Stedd
     * @return полезные данные, пришедшие в ответе
     */
    public byte[] getData() {
        return this.data;
    }

    /**
     * Преобразование ответа при работе с SAM-модулем в строку.
     * @author Namespace Stedd
     * @return строчный ответ при работе с SAM-модулем
     */
    @Override
    public String toString() {
        String sw2 = ExoByte.bytesToHexString(this.additionalSw2Byte);
        return "ACK={" + this.ack.toString() +
                "}, SW={" + (this.code != null ? this.code.toString().replaceAll("0xxx", "0x" + sw2) : null) +
                "}, SW2={" + sw2 +
                "}, data={" + ExoByte.bytesToHexString(this.data) +
                '}';
    }

    /**
     * Код ответа при работе с SAM-модулем.
     * <br>
     * <a href="https://arfan.wordpress.com/2015/08/13/list-of-sw1-sw2-in-smart-card/">List Of SW1 SW2 in Smart Card</a>
     * <br>
     * <a href="https://emv.cool/2020/12/23/Complete-list-of-APDU-responses/">Complete list of APDU responses</a>
     * <br>
     * <a href="https://payprobe.io/tools/apdu-responses">APDU Response Codes</a>
     * @author Namespace Stedd
     */
    public enum Code {

        @Notify("Значение имеет большой диапазон \"SW2\"")
        BytesAvailable((byte) 0x61, (byte) 0x7f, Info, "Команда успешно выполнена: доступно 0xxx \"SW2\" байт данных, которые могут быть запрошены с помощью GET RESPONSE", "Command successfully executed; 0xxx \"SW2\" bytes of data are available and can be requested using GET RESPONSE"),

        NVRamNotChanged((byte) 0x62, (byte) 0x00, Warning, "Информация не указана (NV-Ram не изменён)", "No information given (NV-Ram not changed)"),

        NVRamNotChanged1((byte) 0x62, (byte) 0x01, Warning, "NV-Ram не изменена 1", "NV-Ram not changed 1"),

        PartOfReturnedDataMayBeCorrupted((byte) 0x62, (byte) 0x81, Warning, "Часть возвращённых данных может быть повреждена", "Part of returned data may be corrupted"),

        EndOfFileOrRecordReached((byte) 0x62, (byte) 0x82, Warning, "Конец файла/записи, достигнутый до считывания файловых байт", "End of file/record reached before reading Le bytes"),

        SelectedFileInvalidated((byte) 0x62, (byte) 0x83, Warning, "Выбранный файл признан недействительным", "Selected file invalidated"),

        FCINotFormatedAccordingToISO((byte) 0x62, (byte) 0x84, Warning, "Выбранный файл недопустим. FCI не сформирован в соответствии с ISO", "Selected file is not valid. FCI not formated according to ISO"),

        NoPurseEngineEnslavedForR3bc((byte) 0x62, (byte) 0x85, Warning, "Ни один движок кошельков не занят для R3bc", "No Purse Engine enslaved for R3bc"),

        NoInputDataAvailableFromASensorOnTheCard((byte) 0x62, (byte) 0x86, Warning, "Входные данные с датчика на плате отсутствуют", "No input data available from a sensor on the card"),

        AtLeastOneOfTheReferencedRecordsIsDeactivated((byte) 0x62, (byte) 0x87, Warning, "По крайней мере, одна из записей, на которую даны ссылки, деактивирована (ISO/IEC 7816-4:2013 и более поздние версии; отсутствует в таблицах OpenSC, pyscard или osmocom).", "At least one of the referenced records is deactivated (ISO/IEC 7816-4:2013 and later; not in the OpenSC, pyscard or osmocom tables)"),

        WrongRMAC((byte) 0x62, (byte) 0xa2, Warning, "Неправильный R-MAC", "Wrong R-MAC"),

        CardLocked((byte) 0x62, (byte) 0xa4, Warning, "Карта заблокирована до сброса", "Card locked (during reset())"),

        CounterWithValue0((byte) 0x62, (byte) 0xc0, Warning, "Счётчик со значением 0 (зависит от команды)", "Counter with value 0 (command dependent)"),

        CounterWithValue1((byte) 0x62, (byte) 0xc1, Warning, "Счётчик со значением 1 (зависит от команды)", "Counter with value 1 (command dependent)"),

        CounterWithValue2((byte) 0x62, (byte) 0xc2, Warning, "Счётчик со значением 2 (зависит от команды)", "Counter with value 2 (command dependent)"),

        CounterWithValue3((byte) 0x62, (byte) 0xc3, Warning, "Счётчик со значением 3 (зависит от команды)", "Counter with value 3 (command dependent)"),

        CounterWithValue4((byte) 0x62, (byte) 0xc4, Warning, "Счётчик со значением 4 (зависит от команды)", "Counter with value 4 (command dependent)"),

        CounterWithValue5((byte) 0x62, (byte) 0xc5, Warning, "Счётчик со значением 5 (зависит от команды)", "Counter with value 5 (command dependent)"),

        CounterWithValue6((byte) 0x62, (byte) 0xc6, Warning, "Счётчик со значением 6 (зависит от команды)", "Counter with value 6 (command dependent)"),

        CounterWithValue7((byte) 0x62, (byte) 0xc7, Warning, "Счётчик со значением 7 (зависит от команды)", "Counter with value 7 (command dependent)"),

        CounterWithValue8((byte) 0x62, (byte) 0xc8, Warning, "Счётчик со значением 8 (зависит от команды)", "Counter with value 8 (command dependent)"),

        CounterWithValue9((byte) 0x62, (byte) 0xc9, Warning, "Счётчик со значением 9 (зависит от команды)", "Counter with value 9 (command dependent)"),

        CounterWithValueA((byte) 0x62, (byte) 0xca, Warning, "Счётчик со значением A (зависит от команды)", "Counter with value A (command dependent)"),

        CounterWithValueB((byte) 0x62, (byte) 0xcb, Warning, "Счётчик со значением B (зависит от команды)", "Counter with value B (command dependent)"),

        CounterWithValueC((byte) 0x62, (byte) 0xcc, Warning, "Счётчик со значением C (зависит от команды)", "Counter with value C (command dependent)"),

        CounterWithValueD((byte) 0x62, (byte) 0xcd, Warning, "Счётчик со значением D (зависит от команды)", "Counter with value D (command dependent)"),

        CounterWithValueE((byte) 0x62, (byte) 0xce, Warning, "Счётчик со значением E (зависит от команды)", "Counter with value E (command dependent)"),

        CounterWithValueF((byte) 0x62, (byte) 0xcf, Warning, "Счётчик со значением F (зависит от команды)", "Counter with value F (command dependent)"),

        WrongCMAC((byte) 0x62, (byte) 0xf1, Warning, "Неправильный C-MAC", "Wrong C-MAC"),

        MoreDataAvailableAndProactiveCommandPending((byte) 0x62, (byte) 0xf2, Warning, "Доступно больше данных и ожидаются упреждающие команды (ETSI TS 102 221)", "More data available and proactive command pending (ETSI TS 102 221)"),

        InternalReset((byte) 0x62, (byte) 0xf3, Warning, "Внутренний сброс", "Internal reset"),

        DefaultAgentLocked((byte) 0x62, (byte) 0xf5, Warning, "Агент по умолчанию заблокирован", "Default agent locked"),

        CardholderLocked((byte) 0x62, (byte) 0xf7, Warning, "Владелец карты заблокирован", "Cardholder locked"),

        BasementIsCurrentAgent((byte) 0x62, (byte) 0xf8, Warning, "Основание – действующий агент", "Basement is current agent"),

        CALCKeySetNotUnblocked((byte) 0x62, (byte) 0xf9, Warning, "Набор клавиш CALC не разблокирован", "CALC Key Set not unblocked"),

        @Notify("Значение имеет большой диапазон \"SW2\"")
        NonVolatileMemoryUnchanged((byte) 0x62, (byte) 0x7f, Warning, "Предупреждение, энергонезависимая память не изменена 0xxx \"SW2\" – с 0x6202 по 0x6280: запуск с помощью карты памяти (ISO/IEC 7816-4:2013 и более поздних версий); другие значения не определены", "Warning, non-volatile memory unchanged 0xxx \"SW2\" – 0x6202 to 0x6280: triggering by the card (ISO/IEC 7816-4:2013 and later); other values not defined"),

        NVRamChanged((byte) 0x63, (byte) 0x00, Warning, "Информация не указана (изменено значение NV-Ram)", "No information given (NV-Ram changed)"),

        UnsuccessfulComparison((byte) 0x63, (byte) 0x40, Warning, "Неудачное сравнение, значение зависит от команды (ISO/IEC 7816-4:2013 и более поздних версий; отсутствует в таблицах OpenSC, pyscard или osmocom)", "Unsuccessful comparison, meaning depends on the command (ISO/IEC 7816-4:2013 and later; not in the OpenSC, pyscard or osmocom tables)"),

        FileFilledUpByTheLastWrite((byte) 0x63, (byte) 0x81, Warning, "Файл заполнен с момента последней записи. Загрузка/обновление не разрешены", "File filled up by the last write. Loading/updating is not allowed"),

        CardKeyNotSupported((byte) 0x63, (byte) 0x82, Warning, "Ключ-карта не поддерживается", "Card key not supported"),

        ReaderKeyNotSupported((byte) 0x63, (byte) 0x83, Warning, "Ключ считывателя не поддерживается", "Reader key not supported"),

        PlaintextTransmissionNotSupported((byte) 0x63, (byte) 0x84, Warning, "Передача открытого текста не поддерживается", "Plaintext transmission not supported"),

        SecuredTransmissionNotSupported((byte) 0x63, (byte) 0x85, Warning, "Защищённая передача данных не поддерживается", "Secured transmission not supported"),

        VolatileMemoryIsNotAvailable((byte) 0x63, (byte) 0x86, Warning, "Энергозависимая память недоступна", "Volatile memory is not available"),

        NonVolatileMemoryIsNotAvailable((byte) 0x63, (byte) 0x87, Warning, "Энергонезависимая память недоступна", "Non-volatile memory is not available"),

        KeyNumberNotValid((byte) 0x63, (byte) 0x88, Warning, "Недействительный номер ключа", "Key number not valid"),

        KeyLengthIsNotCorrect((byte) 0x63, (byte) 0x89, Warning, "Неверная длина ключа", "Key length is not correct"),

        VerifyFailNoTryLeft((byte) 0x63, (byte) 0xc0, Warning, "Проверка завершилась неудачей, попыток не осталось", "Verify fail, no try left"),

        VerifyFail1TryLeft((byte) 0x63, (byte) 0xc1, Warning, "Проверка завершилась неудачей, 1 попытка осталась", "Verify fail, 1 try left"),

        VerifyFail2TryLeft((byte) 0x63, (byte) 0xc2, Warning, "Проверка завершилась неудачей, 2 попытки остались", "Verify fail, 2 try left"),

        VerifyFail3TryLeft((byte) 0x63, (byte) 0xc3, Warning, "Проверка завершилась неудачей, 3 попытки остались", "Verify fail, 3 try left"),

        CounterHasReachedTheValue4((byte) 0x63, (byte) 0xc4, Warning, "Счётчик достиг значения 4 (зависит от команды)", "The counter has reached the value 4 (command dependent)"),

        CounterHasReachedTheValue5((byte) 0x63, (byte) 0xc5, Warning, "Счётчик достиг значения 5 (зависит от команды)", "The counter has reached the value 5 (command dependent)"),

        CounterHasReachedTheValue6((byte) 0x63, (byte) 0xc6, Warning, "Счётчик достиг значения 6 (зависит от команды)", "The counter has reached the value 6 (command dependent)"),

        CounterHasReachedTheValue7((byte) 0x63, (byte) 0xc7, Warning, "Счётчик достиг значения 7 (зависит от команды)", "The counter has reached the value 7 (command dependent)"),

        CounterHasReachedTheValue8((byte) 0x63, (byte) 0xc8, Warning, "Счётчик достиг значения 8 (зависит от команды)", "The counter has reached the value 8 (command dependent)"),

        CounterHasReachedTheValue9((byte) 0x63, (byte) 0xc9, Warning, "Счётчик достиг значения 9 (зависит от команды)", "The counter has reached the value 9 (command dependent)"),

        CounterHasReachedTheValueA((byte) 0x63, (byte) 0xca, Warning, "Счётчик достиг значения A (зависит от команды)", "The counter has reached the value A (command dependent)"),

        CounterHasReachedTheValueB((byte) 0x63, (byte) 0xcb, Warning, "Счётчик достиг значения B (зависит от команды)", "The counter has reached the value B (command dependent)"),

        CounterHasReachedTheValueC((byte) 0x63, (byte) 0xcc, Warning, "Счётчик достиг значения C (зависит от команды)", "The counter has reached the value C (command dependent)"),

        CounterHasReachedTheValueD((byte) 0x63, (byte) 0xcd, Warning, "Счётчик достиг значения D (зависит от команды)", "The counter has reached the value D (command dependent)"),

        CounterHasReachedTheValueE((byte) 0x63, (byte) 0xce, Warning, "Счётчик достиг значения E (зависит от команды)", "The counter has reached the value E (command dependent)"),

        CounterHasReachedTheValueF((byte) 0x63, (byte) 0xcf, Warning, "Счётчик достиг значения F (зависит от команды)", "The counter has reached the value F (command dependent)"),

        MoreDataExpected((byte) 0x63, (byte) 0xf1, Warning, "Ожидается больше данных", "More data expected"),

        ProactiveCommandPending((byte) 0x63, (byte) 0xf2, Warning, "Ожидается больше данных и упреждающей команды", "More data expected and proactive command pending"),

        @Notify("Значение имеет большой диапазон \"SW2\"")
        NonVolatileMemoryChanged((byte) 0x63, (byte) 0x7f, Warning, "Предупреждение, изменена энергонезависимая память – значение 0xxx \"SW2\" не определено ISO/IEC 7816-4", "Warning, non-volatile memory changed – value 0xxx \"SW2\" not defined by ISO/IEC 7816-4"),

        NVRamUnchanged((byte) 0x64, (byte) 0x00, Error, "Информация не указана (NV-Ram не изменён)", "No information given (NV-Ram not changed)"),

        CommandTimeout((byte) 0x64, (byte) 0x01, Error, "Время ожидания команды истекло. Карта требует немедленного ответа", "Command timeout. Immediate response required by the card"),

        @Notify("Значение имеет большой диапазон \"SW2\"")
        ExecutionErrorNonVolatileMemoryUnchanged((byte) 0x64, (byte) 0x7f, Error, "Ошибка выполнения, энергонезависимая память не изменена 0xxx \"SW2\" – с 6402 по 6480: запуск с помощью карты (ISO/IEC 7816-4:2013 и более поздних версий); другие значения не определены", "Execution error, non-volatile memory unchanged 0xxx \"SW2\" – 6402 to 6480: triggering by the card (ISO/IEC 7816-4:2013 and later); other values not defined"),

        NoInformationGiven((byte) 0x65, (byte) 0x00, Error, "Информация не указана", "No information given"),

        WriteErrorMemoryFailure((byte) 0x65, (byte) 0x01, Error, "Ошибка записи. Сбой в работе памяти. Возникли проблемы с записью или чтением EEPROM. Эта ошибка также может быть вызвана другими аппаратными неполадками", "Write error. Memory failure. There have been problems in writing or reading the EEPROM. Other hardware problems may also bring this error"),

        MemoryFailure((byte) 0x65, (byte) 0x81, Error, "Сбой в работе памяти", "Memory failure"),

        @Notify("Значение имеет большой диапазон \"SW2\"")
        ExecutionErrorNonVolatileMemoryChanged((byte) 0x65, (byte) 0x7f, Error, "Ошибка выполнения, изменена энергонезависимая память – значение 0xxx \"SW2\" не определено ISO/IEC 7816-4", "Execution error, non-volatile memory changed – value 0xxx \"SW2\" not defined by ISO/IEC 7816-4"),

        Timeout((byte) 0x66, (byte) 0x00, Security, "Ошибка при получении (тайм-аут)", "Error while receiving (timeout)"),

        CharacterParityError((byte) 0x66, (byte) 0x01, Security, "Ошибка при получении (ошибка проверки чётности символов)", "Error while receiving (character parity error)"),

        WrongChecksum((byte) 0x66, (byte) 0x02, Security, "Неверная контрольная сумма", "Wrong checksum"),

        TheCurrentDFFileWithoutFCI((byte) 0x66, (byte) 0x03, Security, "Текущий файл DF без FCI", "The current DF file without FCI"),

        NoSFOrKFUnderTheCurrentDF((byte) 0x66, (byte) 0x04, Security, "Нет SF или KF в соответствии с текущим DF", "No SF or KF under the current DF"),

        IncorrectEncryptionDecryptionPadding((byte) 0x66, (byte) 0x69, Security, "Неправильное заполнение данных для шифрования/дешифрования", "Incorrect Encryption/Decryption Padding"),

        @Notify("Значение имеет большой диапазон \"SW2\"")
        SecurityRelatedIssue((byte) 0x66, (byte) 0x7f, Security, "Проблема, связанная с безопасностью – стандарт ISO/IEC 7816-4 зарезервировал значение \"SW1\" 66 для проблем безопасности; значения 0xxx \"SW2\" зависят от карты памяти.", "Security-related issue – \"SW1\" 66 is reserved for security issues by ISO/IEC 7816-4; 0xxx \"SW2\" values are card-specific"),

        WrongLength((byte) 0x67, (byte) 0x00, Error, "Неправильная длина", "Wrong length"),

        @Notify("Значение имеет большой диапазон \"SW2\"")
        LengthIncorrect((byte) 0x67, (byte) 0x7f, Error, "Неправильная длина 0xxx \"SW2\"", "Length incorrect (procedure 0xxx \"SW2\")"),

        TheRequestFunctionIsNotSupportedByTheCard((byte) 0x68, (byte) 0x00, Error, "Информация не указана (функция запроса не поддерживается картой)", "No information given (The request function is not supported by the card)"),

        LogicalChannelNotSupported((byte) 0x68, (byte) 0x81, Error, "Карта не поддерживает указанный логический канал", "Logical channel not supported"),

        SecureMessagingNotSupported((byte) 0x68, (byte) 0x82, Error, "Карта не поддерживает указанный вид Secure Messaging", "Secure messaging not supported"),

        LastCommandOfTheChainExpected((byte) 0x68, (byte) 0x83, Error, "Ожидается последняя команда в цепочке", "Last command of the chain expected"),

        CommandChainingNotSupported((byte) 0x68, (byte) 0x84, Error, "Цепочка команд не поддерживается", "Command chaining not supported"),

        @Notify("Значение имеет большой диапазон \"SW2\"")
        FunctionInCLANotSupported((byte) 0x68, (byte) 0x7f, Error, "Функция в CLA не поддерживается – значение 0xxx \"SW2\" не определено ISO/IEC 7816-4", "Function in CLA not supported – value 0xxx \"SW2\" not defined by ISO/IEC 7816-4"),

        CommandNotAllowed((byte) 0x69, (byte) 0x00, Error, "Информация не указана (команда запрещена)", "No information given (Command not allowed)"),

        InactiveState((byte) 0x69, (byte) 0x01, Error, "Команда не принята (неактивное состояние)", "Command not accepted (inactive state)"),

        CommandIncompatibleWithFileStructure((byte) 0x69, (byte) 0x81, Error, "Команда, несовместимая со структурой файла", "Command incompatible with file structure"),

        SecurityConditionNotSatisfied((byte) 0x69, (byte) 0x82, Error, "Не выполнено условие безопасности", "Security condition not satisfied"),

        AuthenticationMethodBlocked((byte) 0x69, (byte) 0x83, Error, "Заблокирован метод аутентификации", "Authentication method blocked"),

        ReferencedDataReversiblyBlocked((byte) 0x69, (byte) 0x84, Error, "Данные, на которые ссылаются, обратимо блокируются (становятся недействительными)", "Referenced data reversibly blocked (invalidated)"),

        ConditionsOfUseNotSatisfied((byte) 0x69, (byte) 0x85, Error, "Не соблюдены условия использования", "Conditions of use not satisfied"),

        NoCurrentEF((byte) 0x69, (byte) 0x86, Error, "Команда запрещена (нет текущего EF)", "Command not allowed (no current EF)"),

        ExpectedSecureMessagingObjectMissing((byte) 0x69, (byte) 0x87, Error, "Ожидаемый объект защищённого обмена сообщениями (SM) отсутствует", "Expected secure messaging (SM) object missing"),

        IncorrectSecureMessagingDataObject((byte) 0x69, (byte) 0x88, Error, "Неверный объект данных защищённого обмена сообщениями (SM)", "Incorrect secure messaging (SM) data object"),

        Reserved((byte) 0x69, (byte) 0x8d, Error, "Зарезервировано", "Reserved"),

        DataMustBeUpdatedAgain((byte) 0x69, (byte) 0x96, Error, "Данные должны быть обновлены ещё раз", "Data must be updated again"),

        AppletSelectionFailed((byte) 0x69, (byte) 0x99, Error, "Ошибка выбора апплета (ошибка выбора Java-карты ISO7816.SW_APPLET_SELECT_FAILED; карты глобальной платформы)", "Applet selection failed (Java Card ISO7816.SW_APPLET_SELECT_FAILED; GlobalPlatform cards)"),

        POL1OfTheCurrentlyEnabledProfilePreventsThisAction((byte) 0x69, (byte) 0xe1, Error, "Параметр POL1 текущего включённого профиля предотвращает это действие", "POL1 of the currently Enabled Profile prevents this action"),

        PermissionDenied((byte) 0x69, (byte) 0xf0, Error, "В разрешении отказано", "Permission Denied"),

        PermissionDeniedMissingPrivilege((byte) 0x69, (byte) 0xf1, Error, "В разрешении отказано – Отсутствует привилегия", "Permission Denied – Missing Privilege"),

        @Notify("Значение имеет большой диапазон \"SW2\"")
        CommandNotAllowedValueNotDefined((byte) 0x69, (byte) 0x7f, Error, "Команда не разрешена – значение 0xxx \"SW2\" не определено ISO/IEC 7816-4", "Command not allowed – value 0xxx \"SW2\" not defined by ISO/IEC 7816-4"),

        BytesP1AndOrP2AreIncorrect((byte) 0x6a, (byte) 0x00, Error, "Информация не указана (байты P1 и/или P2 неверны)", "No information given (Bytes P1 and/or P2 are incorrect)"),

        TheParametersInTheDataFieldAreIncorrect((byte) 0x6a, (byte) 0x80, Error, "Параметры в поле данных указаны неверно", "The parameters in the data field are incorrect"),

        FunctionNotSupported((byte) 0x6a, (byte) 0x81, Error, "Функция не поддерживается", "Function not supported"),

        FileNotFound((byte) 0x6a, (byte) 0x82, Error, "Файл не найден", "File not found"),

        RecordNotFound((byte) 0x6a, (byte) 0x83, Error, "Запись не найдена", "Record not found"),

        ThereIsInsufficientMemorySpaceInRecordOrFile((byte) 0x6a, (byte) 0x84, Error, "В записи или файле недостаточно места в памяти", "There is insufficient memory space in record or file"),

        LcInconsistentWithTLVStructure((byte) 0x6a, (byte) 0x85, Error, "Lc несовместим со структурой TLV", "Lc inconsistent with TLV structure"),

        IncorrectP1OrP2Parameter((byte) 0x6a, (byte) 0x86, Error, "Неверный параметр P1 или P2", "Incorrect P1 or P2 parameter"),

        LcInconsistentWithP1P2((byte) 0x6a, (byte) 0x87, Error, "Lc несовместим с P1 или P2", "Lc inconsistent with P1-P2"),

        ReferencedDataNotFound((byte) 0x6a, (byte) 0x88, Error, "Ссылочные данные не найдены", "Referenced data not found"),

        FileAlreadyExists((byte) 0x6a, (byte) 0x89, Error, "Файл уже существует", "File already exists"),

        DFNameAlreadyExists((byte) 0x6a, (byte) 0x8a, Error, "Имя DF уже существует", "DF name already exists"),

        WrongParameterValue((byte) 0x6a, (byte) 0xf0, Error, "Неверное значение параметра", "Wrong parameter value"),

        @Notify("Значение имеет большой диапазон \"SW2\"")
        WrongParametersP1P2ValueNotDefined((byte) 0x6a, (byte) 0x7f, Error, "Неверный(-e) параметр(ы) P1-P2 – значение 0xxx \"SW2\" не определено ISO/IEC 7816-4", "Wrong parameters P1-P2 – value 0xxx \"SW2\" not defined by ISO/IEC 7816-4"),

        WrongParametersP1P2((byte) 0x6b, (byte) 0x00, Error, "Неверный(-e) параметр(ы) P1-P2", "Wrong parameter(s) P1-P2"),

        @Notify("Значение имеет большой диапазон \"SW2\"")
        ReferenceIncorrect((byte) 0x6b, (byte) 0x7f, Error, "Неверная ссылка (процедурный байт 0xxx), см. ISO 7816-3", "Reference incorrect (procedure byte 0xxx), (ISO 7816-3)"),

        IncorrectP3Length((byte) 0x6c, (byte) 0x00, Error, "Неправильная длина P3", "Incorrect P3 length"),

        @Notify("Значение имеет большой диапазон \"SW2\"")
        BadLengthValueInLe((byte) 0x6c, (byte) 0x7f, Error, "Неверное значение длины файла; 0xxx \"SW2\" – это правильный точный файл", "Bad length value in Le; 0xxx \"SW2\" is the correct exact Le"),

        InstructionCodeNotSupportedOrInvalid((byte) 0x6d, (byte) 0x00, Error, "Код инструкции не поддерживается или недействителен", "Instruction code not supported or invalid"),

        @Notify("Значение имеет большой диапазон \"SW2\"")
        InstructionCodeNotProgrammedOrInvalidWithProcedureByte((byte) 0x6d, (byte) 0x7f, Error, "Код инструкции не запрограммирован или неверен (процедурный байт 0xxx), см. ISO 7816-3", "Instruction code not programmed or invalid (procedure byte 0xxx), (ISO 7816-3)"),

        ClassNotSupported((byte) 0x6e, (byte) 0x00, Error, "Класс не поддерживается", "Class not supported"),

        @Notify("Значение имеет большой диапазон \"SW2\"")
        InstructionClassNotSupported((byte) 0x6e, (byte) 0x7f, Error, "Класс команд не поддерживается (процедурный байт 0xxx), см. ISO 7816-3", "Instruction class not supported (procedure byte 0xxx), (ISO 7816-3)"),

        CommandAborted((byte) 0x6f, (byte) 0x00, Error, "Команда прервана – более точная диагностика невозможна (например, ошибка операционной системы).", "Command aborted – more exact diagnosis not possible (e.g., operating system error)"),

        CardDead((byte) 0x6f, (byte) 0xff, Error, "Карта разряжена (чрезмерное использование, ...)", "Card dead (overuse, …)"),

        @Notify("Значение имеет большой диапазон \"SW2\"")
        NoPreciseDiagnosis((byte) 0x6f, (byte) 0x7f, Error, "Нет точного диагноза (процедурный байт 0xxx), см. ISO 7816-3", "No precise diagnosis (procedure byte 0xxx), (ISO 7816-3)"),

        OKSuccessfullyExecuted((byte) 0x90, (byte) 0x00, Info, "Команда выполнена успешно", "Command successfully executed (OK)"),

        PINNotSuccessfullyVerified((byte) 0x90, (byte) 0x04, Warning, "PIN-код не был успешно подтверждён, осталось 3 или более попыток ввода", "PIN not successfully verified, 3 or more PIN tries left"),

        KeyFileNotFound((byte) 0x90, (byte) 0x08, Status, "Ключ/файл не найден", "Key/file not found"),

        UnblockTryCounterHasReachedZero((byte) 0x90, (byte) 0x80, Warning, "Счётчик попыток разблокировки достиг нуля", "Unblock Try Counter has reached zero"),

        OK((byte) 0x91, (byte) 0x00, Status, "ОК", "OK"),

        StatesHasWrongValue((byte) 0x91, (byte) 0x01, Status, "States.activity, States.lockStatus или States.lockable имеет неправильное значение", "States.activity, States.lock Status or States.lockable has wrong value"),

        TransactionNumberReachedItsLimit((byte) 0x91, (byte) 0x02, Status, "Количество транзакций достигло своего предела", "Transaction number reached its limit"),

        NoChanges((byte) 0x91, (byte) 0x0c, Status, "Нет изменений", "No changes"),

        InsufficientNVMemoryToCompleteCommand((byte) 0x91, (byte) 0x0e, Status, "Недостаточно NV-Memory для выполнения команды", "Insufficient NV-Memory to complete command"),

        CommandCodeNotSupported((byte) 0x91, (byte) 0x1c, Status, "Командный код не поддерживается", "Command code not supported"),

        CRCOrMACDoesNotMatchData((byte) 0x91, (byte) 0x1e, Status, "CRC или MAC не совпадают с данными", "CRC or MAC does not match data"),

        InvalidKeyNumberSpecified((byte) 0x91, (byte) 0x40, Status, "Указан неверный номер ключа", "Invalid key number specified"),

        LengthOfCommandStringInvalid((byte) 0x91, (byte) 0x7e, Status, "Недопустимая длина командной строки", "Length of command string invalid"),

        NotAllowTheRequestedCommand((byte) 0x91, (byte) 0x9d, Status, "Не разрешено выполнение запрошенной команды", "Not allow the requested command"),

        ValueOfTheParameterInvalid((byte) 0x91, (byte) 0x9e, Status, "Недопустимое значение параметра", "Value of the parameter invalid"),

        RequestedAIDNotPresentOnPICC((byte) 0x91, (byte) 0xa0, Status, "Запрашиваемый AID отсутствует в PICC", "Requested AID not present on PICC"),

        UnrecoverableErrorWithinApplication((byte) 0x91, (byte) 0xa1, Status, "Неустранимая ошибка в приложении", "Unrecoverable error within application"),

        AuthenticationStatusDoesNotAllowTheRequestedCommand((byte) 0x91, (byte) 0xae, Status, "Статус проверки подлинности не позволяет выполнить запрошенную команду", "Authentication status does not allow the requested command"),

        AdditionalDataFrameIsExpectedToBeSent((byte) 0x91, (byte) 0xaf, Status, "Ожидается, что будет отправлен дополнительный кадр данных", "Additional data frame is expected to be sent"),

        OutOfBoundary((byte) 0x91, (byte) 0xbe, Status, "За пределами границ", "Out of boundary"),

        UnrecoverableErrorWithinPICC((byte) 0x91, (byte) 0xc1, Status, "Неустранимая ошибка в PICC", "Unrecoverable error within PICC"),

        PreviousCommandWasNotFullyCompleted((byte) 0x91, (byte) 0xca, Status, "Предыдущая команда была выполнена не полностью", "Previous Command was not fully completed"),

        PICCWasDisabledByAnUnrecoverableError((byte) 0x91, (byte) 0xcd, Status, "PICC был отключён из-за неисправимой ошибки", "PICC was disabled by an unrecoverable error"),

        NumberOfApplicationsLimitedTo28((byte) 0x91, (byte) 0xce, Status, "Количество заявок ограничено до 28", "Number of Applications limited to 28"),

        FileOrApplicationAlreadyExists((byte) 0x91, (byte) 0xde, Status, "Файл или приложение уже существует", "File or application already exists"),

        CouldNotCompleteNVWriteOperationDueToLossOfPower((byte) 0x91, (byte) 0xee, Status, "Не удалось завершить операцию сетевой записи из-за потери питания", "Could not complete NV-write operation due to loss of power"),

        SpecifiedFileNumberDoesNotExist((byte) 0x91, (byte) 0xf0, Status, "Указанный номер файла не существует", "Specified file number does not exist"),

        UnrecoverableErrorWithinFile((byte) 0x91, (byte) 0xf1, Status, "Неустранимая ошибка в файле", "Unrecoverable error within file"),

        @Notify("Значение имеет большой диапазон \"SW2\"")
        NormalEndingWithExtraInformationFromTheProactiveUICC((byte) 0x91, (byte) 0x7f, Status, "Обычное завершение с дополнительной информацией от упреждающего UICC; 0xxx \"SW2\" = длина ожидающей упреждающей команды (ETSI TS 102 221)", "Normal ending with extra information from the proactive UICC; 0xxx \"SW2\" = length of the pending proactive command (ETSI TS 102 221)"),

        WritingToEEPROMSuccessfulAfter0Attempts((byte) 0x92, (byte) 0x00, Info, "Запись в EEPROM завершилась успешно после 0 попыток", "Writing to EEPROM successful after 0 attempts"),

        WritingToEEPROMSuccessfulAfter1Attempts((byte) 0x92, (byte) 0x01, Info, "Запись в EEPROM завершилась успешно после 1 попыток", "Writing to EEPROM successful after 1 attempts"),

        WritingToEEPROMSuccessfulAfter2Attempts((byte) 0x92, (byte) 0x02, Info, "Запись в EEPROM завершилась успешно после 2 попыток", "Writing to EEPROM successful after 2 attempts"),

        WritingToEEPROMSuccessfulAfter3Attempts((byte) 0x92, (byte) 0x03, Info, "Запись в EEPROM завершилась успешно после 3 попыток", "Writing to EEPROM successful after 3 attempts"),

        WritingToEEPROMSuccessfulAfter4Attempts((byte) 0x92, (byte) 0x04, Info, "Запись в EEPROM завершилась успешно после 4 попыток", "Writing to EEPROM successful after 4 attempts"),

        WritingToEEPROMSuccessfulAfter5Attempts((byte) 0x92, (byte) 0x05, Info, "Запись в EEPROM завершилась успешно после 5 попыток", "Writing to EEPROM successful after 5 attempts"),

        WritingToEEPROMSuccessfulAfter6Attempts((byte) 0x92, (byte) 0x06, Info, "Запись в EEPROM завершилась успешно после 6 попыток", "Writing to EEPROM successful after 6 attempts"),

        WritingToEEPROMSuccessfulAfter7Attempts((byte) 0x92, (byte) 0x07, Info, "Запись в EEPROM завершилась успешно после 7 попыток", "Writing to EEPROM successful after 7 attempts"),

        WritingToEEPROMSuccessfulAfter8Attempts((byte) 0x92, (byte) 0x08, Info, "Запись в EEPROM завершилась успешно после 8 попыток", "Writing to EEPROM successful after 8 attempts"),

        WritingToEEPROMSuccessfulAfter9Attempts((byte) 0x92, (byte) 0x09, Info, "Запись в EEPROM завершилась успешно после 9 попыток", "Writing to EEPROM successful after 9 attempts"),

        WritingToEEPROMSuccessfulAfter10Attempts((byte) 0x92, (byte) 0x0a, Info, "Запись в EEPROM завершилась успешно после 10 попыток", "Writing to EEPROM successful after 10 attempts"),

        WritingToEEPROMSuccessfulAfter11Attempts((byte) 0x92, (byte) 0x0b, Info, "Запись в EEPROM завершилась успешно после 11 попыток", "Writing to EEPROM successful after 11 attempts"),

        WritingToEEPROMSuccessfulAfter12Attempts((byte) 0x92, (byte) 0x0c, Info, "Запись в EEPROM завершилась успешно после 12 попыток", "Writing to EEPROM successful after 12 attempts"),

        WritingToEEPROMSuccessfulAfter13Attempts((byte) 0x92, (byte) 0x0d, Info, "Запись в EEPROM завершилась успешно после 13 попыток", "Writing to EEPROM successful after 13 attempts"),

        WritingToEEPROMSuccessfulAfter14Attempts((byte) 0x92, (byte) 0x0e, Info, "Запись в EEPROM завершилась успешно после 14 попыток", "Writing to EEPROM successful after 14 attempts"),

        WritingToEEPROMSuccessfulAfter15Attempts((byte) 0x92, (byte) 0x0f, Info, "Запись в EEPROM завершилась успешно после 15 попыток", "Writing to EEPROM successful after 15 attempts"),

        NoMoreStorageAvailable((byte) 0x92, (byte) 0x10, Error, "Недостаточно памяти. Больше нет места для хранения", "Insufficient memory. No more storage available"),

        WritingToEEPROMNotSuccessful((byte) 0x92, (byte) 0x40, Error, "Запись в EEPROM не удалась", "Writing to EEPROM not successful"),

        IntegrityError((byte) 0x93, (byte) 0x01, Status, "Ошибка целостности", "Integrity error"),

        CandidateS2Invalid((byte) 0x93, (byte) 0x02, Status, "Кандидат S2 недействителен", "Candidate S2 invalid"),

        ApplicationIsPermanentlyLocked((byte) 0x93, (byte) 0x03, Error, "Приложение навсегда заблокировано", "Application is permanently locked"),

        NoEFSelected((byte) 0x94, (byte) 0x00, Error, "Не выбран EF", "No EF selected"),

        CandidateCurrencyCodeDoesNotMatchPurseCurrency((byte) 0x94, (byte) 0x01, Status, "Код валюты-кандидата не совпадает с валютой кошелька", "Candidate currency code does not match purse currency"),

        CandidateAmountTooHigh((byte) 0x94, (byte) 0x02, Error, "Вне зоны действия сети – неверный адрес (GSM 11.11); некоторые электронные кошельки используют его для обозначения \"Количество кандидатов слишком велико\"", "Out of range – invalid address (GSM 11.11); some e-purses use it for \"Candidate amount too high\""),

        CandidateAmountTooLow((byte) 0x94, (byte) 0x03, Status, "Количество кандидатов слишком мало", "Candidate amount too low"),

        FileIDNotFound((byte) 0x94, (byte) 0x04, Error, "File ID не найден, запись не найдена или образец сравнения не найден", "File ID not found, record not found or comparison pattern not found"),

        ProblemsInTheDataField((byte) 0x94, (byte) 0x05, Status, "Проблемы в области обработки данных", "Problems in the data field"),

        RequiredMACUnavailable((byte) 0x94, (byte) 0x06, Error, "Требуемый MAC недоступен", "Required MAC unavailable"),

        BadCurrency((byte) 0x94, (byte) 0x07, Status, "Плохая валюта: в движке кошельков нет слота с валютой R3bc", "Bad currency: purse engine has no slot with R3bc currency"),

        FileIsInconsistentWithTheCommand((byte) 0x94, (byte) 0x08, Error, "Файл несовместим с командой (GSM 11.11)", "File is inconsistent with the command (GSM 11.11)"),

        BadSequence((byte) 0x95, (byte) 0x80, Status, "Плохая последовательность", "Bad sequence"),

        SlaveNotFound((byte) 0x96, (byte) 0x81, Status, "Подчинённый не найден", "Slave not found"),

        PINBlockedAndUnblockTryCounterIs1Or2((byte) 0x97, (byte) 0x00, Status, "ПИН-код заблокирован, а счётчик попыток разблокировки равен 1 или 2", "PIN blocked and Unblock Try Counter is 1 or 2"),

        MainKeysAreBlocked((byte) 0x97, (byte) 0x02, Status, "Основные ключи заблокированы", "Main keys are blocked"),

        PINNotSuccessfullyVerified3TriesLeft((byte) 0x97, (byte) 0x04, Status, "ПИН-код не был успешно подтверждён, осталось 3 или более попыток ввода", "PIN not successfully verified, 3 or more PIN tries left"),

        BaseKey((byte) 0x97, (byte) 0x84, Status, "Базовый ключ", "Base key"),

        LimitExceededCMACKey((byte) 0x97, (byte) 0x85, Status, "Превышен лимит – ключ C-MAC", "Limit exceeded – C-MAC key"),

        LimitExceededRMACKey((byte) 0x97, (byte) 0x86, Status, "Ошибка SM – Превышен лимит – ключ R-MAC", "SM error – Limit exceeded – R-MAC key"),

        LimitExceededSequenceCounter((byte) 0x97, (byte) 0x87, Status, "Превышен лимит – счётчик последовательностей", "Limit exceeded – sequence counter"),

        LimitExceededRMACLength((byte) 0x97, (byte) 0x88, Status, "Превышен предел – Длина R-MAC", "Limit exceeded – R-MAC length"),

        ServiceNotAvailable((byte) 0x97, (byte) 0x89, Status, "Услуга недоступна", "Service not available"),

        NoPINDefined((byte) 0x98, (byte) 0x02, Error, "ПИН-код не определён", "No PIN defined"),

        AuthenticationFailed((byte) 0x98, (byte) 0x04, Error, "Не выполнены условия доступа, не удалось выполнить аутентификацию", "Access conditions not satisfied, authentication failed"),

        ASKRANDOMOrGIVERANDOMNotExecuted((byte) 0x98, (byte) 0x35, Error, "ASK RANDOM или GIVE RANDOM не выполнено", "ASK RANDOM or GIVE RANDOM not executed"),

        PINVerificationNotSuccessful((byte) 0x98, (byte) 0x40, Error, "Проверка ПИН-кода не прошла успешно", "PIN verification not successful"),

        INCREASEOrDECREASECouldNotBeExecutedBecauseALimitHasBeenReached((byte) 0x98, (byte) 0x50, Error, "INCREASE или DECREASE не может быть выполнено из-за достижения определённого предела", "INCREASE or DECREASE could not be executed because a limit has been reached"),

        AuthenticationErrorIncorrectMAC((byte) 0x98, (byte) 0x62, Error, "Ошибка аутентификации, связанная с конкретным приложением (неверный MAC)", "Authentication Error, application specific (incorrect MAC)"),

        OnePINTryLeft((byte) 0x99, (byte) 0x00, Status, "Осталась одна попытка ввода ПИН-кода", "1 PIN try left"),

        PINNotSuccessfullyVerified1PINTryLeft((byte) 0x99, (byte) 0x04, Status, "ПИН-код не был успешно подтверждён, осталась 1 попытка ввода ПИН-кода", "PIN not successfully verified, 1 PIN try left"),

        CardholderLock((byte) 0x99, (byte) 0x85, Status, "Неправильный статус – Блокировка владельца карты", "Wrong status – Cardholder lock"),

        MissingPrivilege((byte) 0x99, (byte) 0x86, Error, "Недостающая привилегия", "Missing privilege"),

        PINIsNotInstalled((byte) 0x99, (byte) 0x87, Status, "ПИН-код не установлен", "PIN is not installed"),

        WrongStatusRMACState((byte) 0x99, (byte) 0x88, Status, "Неправильный статус – R-MAC-состояние", "Wrong status – R-MAC state"),

        TwoPINTryLeft((byte) 0x9a, (byte) 0x00, Status, "Осталось две попытки ввода ПИН-кода", "2 PIN try left"),

        PINNotSuccessfullyVerified2PINTryLeft((byte) 0x9a, (byte) 0x04, Status, "ПИН-код не был успешно подтверждён, остались 2 попытки ввода ПИН-кода", "PIN not successfully verified, 2 PIN try left"),

        DoubleAgentAID((byte) 0x9a, (byte) 0x71, Status, "Неверное значение параметра – Двойной AID агента", "Wrong parameter value – Double agent AID"),

        DoubleAgentType((byte) 0x9a, (byte) 0x72, Status, "Неверное значение параметра – Двойной тип агента", "Wrong parameter value – Double agent Type"),

        IncorrectCertificateType((byte) 0x9d, (byte) 0x05, Error, "Недействительный тип сертификата", "Incorrect certificate type"),

        IncorrectSessionDataSize((byte) 0x9d, (byte) 0x07, Error, "Неправильный размер данных сеанса", "Incorrect session data size"),

        IncorrectDIRFileRecordSize((byte) 0x9d, (byte) 0x08, Error, "Недействительный размер записи в файле DIR", "Incorrect DIR file record size"),

        IncorrectFCIRecordSize((byte) 0x9d, (byte) 0x09, Error, "Недействительный размер записи FCI", "Incorrect FCI record size"),

        IncorrectCodeSize((byte) 0x9d, (byte) 0x0a, Error, "Недействительный размер кода", "Incorrect code size"),

        InsufficientMemoryToLoadApplication((byte) 0x9d, (byte) 0x10, Error, "Недостаточно памяти для загрузки приложения", "Insufficient memory to load application"),

        InvalidAID((byte) 0x9d, (byte) 0x11, Error, "Недействительный AID", "Invalid AID"),

        DuplicateAID((byte) 0x9d, (byte) 0x12, Error, "Дублирующий AID", "Duplicate AID"),

        ApplicationPreviouslyLoaded((byte) 0x9d, (byte) 0x13, Error, "Ранее загруженное приложение", "Application previously loaded"),

        ApplicationHistoryListFull((byte) 0x9d, (byte) 0x14, Error, "Заполненный список истории приложения", "Application history list full"),

        ApplicationNotOpen((byte) 0x9d, (byte) 0x15, Error, "Приложение не открыто", "Application not open"),

        InvalidOffset((byte) 0x9d, (byte) 0x17, Error, "Недопустимое смещение", "Invalid offset"),

        ApplicationAlreadyLoaded((byte) 0x9d, (byte) 0x18, Error, "Приложение уже загружено", "Application already loaded"),

        InvalidCertificate((byte) 0x9d, (byte) 0x19, Error, "Недействительный сертификат", "Invalid certificate"),

        InvalidSignature((byte) 0x9d, (byte) 0x1a, Error, "Недействительная подпись", "Invalid signature"),

        InvalidKTU((byte) 0x9d, (byte) 0x1b, Error, "Недействительный KTU", "Invalid KTU"),

        MSMControlsNotSet((byte) 0x9d, (byte) 0x1d, Error, "Элементы управления MSM не установлены", "MSM controls not set"),

        ApplicationSignatureDoesNotExist((byte) 0x9d, (byte) 0x1e, Error, "Подпись приложения не существует", "Application signature does not exist"),

        KTUDoesNotExist((byte) 0x9d, (byte) 0x1f, Error, "KTU не существует", "KTU does not exist"),

        ApplicationNotLoaded((byte) 0x9d, (byte) 0x20, Error, "Приложение не загружено", "Application not loaded"),

        InvalidOpenCommandDataLength((byte) 0x9d, (byte) 0x21, Error, "Недопустимая длина данных открытой команды", "Invalid Open command data length"),

        InvalidStartAddress((byte) 0x9d, (byte) 0x30, Error, "Неверный параметр проверки данных (недействительный начальный адрес)", "Check data parameter is incorrect (invalid start address)"),

        InvalidLength((byte) 0x9d, (byte) 0x31, Error, "Неверный параметр проверки данных (недействительная длина)", "Check data parameter is incorrect (invalid length)"),

        IllegalMemoryCheckArea((byte) 0x9d, (byte) 0x32, Error, "Неверный параметр проверки данных (область незаконной проверки памяти)", "Check data parameter is incorrect (illegal memory check area)"),

        InvalidMSMControlsCiphertext((byte) 0x9d, (byte) 0x40, Error, "Недопустимый элемент управления MSM зашифрованным текстом", "Invalid MSM Controls ciphertext"),

        MSMControlsAlreadySet((byte) 0x9d, (byte) 0x41, Error, "Элементы управления MSM уже заданы", "MSM controls already set"),

        SetMSMControlsDataLengthLessThan2Bytes((byte) 0x9d, (byte) 0x42, Error, "Заданная длина элемента управления MSM менее чем 2 байта", "Set MSM Controls data length less than 2 bytes"),

        InvalidMSMControlsDataLength((byte) 0x9d, (byte) 0x43, Error, "Недействительная длина данных элемента управления MSM", "Invalid MSM Controls data length"),

        ExcessMSMControlsCiphertext((byte) 0x9d, (byte) 0x44, Error, "Избыточный элемент управления MSM зашифрованным текстом", "Excess MSM Controls ciphertext"),

        VerificationOfMSMControlsDataFailed((byte) 0x9d, (byte) 0x45, Error, "Проверка элемента управления MSM провалена", "Verification of MSM Controls data failed"),

        InvalidMCDIssuerProductionID((byte) 0x9d, (byte) 0x50, Error, "Недействительный производственный идентификатор эмитента MCD", "Invalid MCD Issuer production ID"),

        InvalidMCDIssuerID((byte) 0x9d, (byte) 0x51, Error, "Недействительный идентификатор эмитента MCD", "Invalid MCD Issuer ID"),

        InvalidSetMSMControlsDataDate((byte) 0x9d, (byte) 0x52, Error, "Недействительная установленная дата элемента управления MSM", "Invalid set MSM controls data date"),

        InvalidMCDNumber((byte) 0x9d, (byte) 0x53, Error, "Недействительное число MCD", "Invalid MCD number"),

        ReservedFieldError1((byte) 0x9d, (byte) 0x54, Error, "Зарезервированное поле ошибки", "Reserved field error"),

        ReservedFieldError2((byte) 0x9d, (byte) 0x55, Error, "Зарезервированное поле ошибки", "Reserved field error"),

        ReservedFieldError3((byte) 0x9d, (byte) 0x56, Error, "Зарезервированное поле ошибки", "Reserved field error"),

        ReservedFieldError4((byte) 0x9d, (byte) 0x57, Error, "Зарезервированное поле ошибки", "Reserved field error"),

        MACVerificationFailed((byte) 0x9d, (byte) 0x60, Error, "Не удалось выполнить проверку MAC", "MAC verification failed"),

        MaximumNumberOfUnblocksReached((byte) 0x9d, (byte) 0x61, Error, "Достигнуто максимальное количество разблокировок", "Maximum number of unblocks reached"),

        CardWasNotBlocked((byte) 0x9d, (byte) 0x62, Error, "Карта не была заблокирована", "Card was not blocked"),

        CryptoFunctionsNotAvailable((byte) 0x9d, (byte) 0x63, Error, "Криптографические функции недоступны", "Crypto functions not available"),

        NoApplicationLoaded((byte) 0x9d, (byte) 0x64, Error, "Приложение не загружено", "No application loaded"),

        PINNotInstalled((byte) 0x9e, (byte) 0x00, Status, "ПИН-код не установлен", "PIN not installed"),

        PINNotSuccessfullyVerifiedPINNotInstalled((byte) 0x9e, (byte) 0x04, Status, "ПИН-код не был успешно подтверждён, ПИН-код не установлен", "PIN not successfully verified, PIN not installed"),

        PINBlockedAndUnblockTryCounterIs3((byte) 0x9f, (byte) 0x00, Status, "ПИН-код заблокирован, а счётчик попыток разблокировки равен 3", "PIN blocked and Unblock Try Counter is 3"),

        PINNotSuccessfullyVerifiedPINBlockedAndUnblockTryCounterIs3((byte) 0x9f, (byte) 0x04, Status, "ПИН-код не был успешно подтверждён, ПИН-код заблокирован, а счётчик попыток разблокировки равен 3", "PIN not successfully verified, PIN blocked and Unblock Try Counter is 3"),

        @Notify("Значение имеет большой диапазон \"SW2\"")
        CommandSuccessfullyExecuted((byte) 0x9f, (byte) 0x7f, Info, "Команда успешно выполнена; доступно 0xxx \"SW2\" байт данных, которые могут быть запрошены с помощью GET RESPONSE", "Command successfully executed; 0xxx \"SW2\" bytes of data are available and can be requested using GET RESPONSE"),

        ;

        /**
         * Код общего состояния завершения команды.
         */
        private final byte sw1;

        /**
         * Уточняющий код.
         */
        private final byte sw2;

        /**
         * Тип кода ответа.
         */
        private final Type type;

        /**
         * Описание кода на русском языке.
         */
        private final String ruDescription;

        /**
         * Описание кода на английском языке.
         */
        private final String enDescription;

        /**
         * Создание кода ответа при работе с SAM-модулем.
         * @author Namespace Stedd
         * @param sw1 код общего состояния завершения команды
         * @param sw2 уточняющий код
         * @param type тип кода ответа
         * @param ruDescription описание кода на русском языке
         * @param enDescription описание кода на английском языке
         */
        Code(byte sw1, byte sw2, Type type, String ruDescription, String enDescription) {
            this.sw1 = sw1;
            this.sw2 = sw2;
            this.type = type;
            this.ruDescription = ruDescription;
            this.enDescription = enDescription;
        }

        /**
         * Получение кода ответа при работе с SAM-модулем по кодам SW1 и SW2.
         * @author Namespace Stedd
         * @param sw1 код общего состояния завершения команды
         * @param sw2 уточняющий код
         * @return код ответа при работе с SAM-модулем
         */
        public static Code getBySwCodes(byte sw1, byte sw2) {
            for (Code samCode : Code.values()) {
                if (samCode.sw1 == sw1 && samCode.sw2 == sw2) {
                    return samCode;
                }
            }
            return switch (sw1) {
                case 0x61 -> BytesAvailable;
                case 0x62 -> NonVolatileMemoryUnchanged;
                case 0x63 -> NonVolatileMemoryChanged;
                case 0x64 -> ExecutionErrorNonVolatileMemoryUnchanged;
                case 0x65 -> ExecutionErrorNonVolatileMemoryChanged;
                case 0x66 -> SecurityRelatedIssue;
                case 0x67 -> LengthIncorrect;
                case 0x68 -> FunctionInCLANotSupported;
                case 0x69 -> CommandNotAllowedValueNotDefined;
                case 0x6a -> WrongParametersP1P2ValueNotDefined;
                case 0x6b -> ReferenceIncorrect;
                case 0x6c -> BadLengthValueInLe;
                case 0x6d -> InstructionCodeNotProgrammedOrInvalidWithProcedureByte;
                case 0x6e -> InstructionClassNotSupported;
                case 0x6f -> NoPreciseDiagnosis;
                case (byte) 0x91 -> NormalEndingWithExtraInformationFromTheProactiveUICC;
                case (byte) 0x9f -> CommandSuccessfullyExecuted;
                default -> null;
            };
        }

        /**
         * Получение кода общего состояния завершения команды.
         * @author Namespace Stedd
         * @return код общего состояния завершения команды
         */
        public byte getSw1() {
            return this.sw1;
        }

        /**
         * Получение уточняющего кода.
         * @author Namespace Stedd
         * @return уточняющий код
         */
        public byte getSw2() {
            return this.sw2;
        }

        /**
         * Получение типа кода ответа.
         * @author Namespace Stedd
         * @return тип кода ответа
         */
        public Type getType() {
            return this.type;
        }

        /**
         * Получение описания кода на русском языке.
         * @author Namespace Stedd
         * @return описание кода на русском языке
         */
        public String getRuDescription() {
            return this.ruDescription;
        }

        /**
         * Получение описания кода на английском языке.
         * @author Namespace Stedd
         * @return описание кода на английском языке
         */
        public String getEnDescription() {
            return this.enDescription;
        }

        /**
         * Преобразование кода ответа при работе с SAM-модулем в строку.
         * @author Namespace Stedd
         * @return строчный код ответа при работе с SAM-модулем
         */
        @Override
        public String toString() {
            return "0x" + ExoByte.bytesToHexString(this.sw1, this.sw2) + " [" + this.type.name() + "]: " + this.ruDescription;
        }

    }

    /**
     * Тип кода ответа.
     * @author Namespace Stedd
     */
    public enum Type {

        /**
         * Информация.
         */
        Info,

        /**
         * Предупреждение.
         */
        Warning,

        /**
         * Ошибка.
         */
        Error,

        /**
         * Безопасность.
         */
        Security,

        /**
         * Статус.
         */
        Status,

        ;

    }

}
