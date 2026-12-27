package namespace.stedd.mifare.plus;

import namespace.stedd.data.type.ExoNumber;
import namespace.stedd.mifare.MifareCmd;

/**
 * Перечисление команд по работе SAM-модуля с Mifare Plus.
 * @author Namespace Stedd
 */
public enum SamMifarePlusCommand implements MifareCmd {

    /**
     * Управление аутентификацией.
     */
    SAMMifarePlusAuthenticate(0xf0, 3),

    /**
     * Управление значениями, записанными в блоках.
     */
    SAMMifarePlusValueOperation(0xf1, 3),

    /**
     * Запрос поддержки виртуальных карт.
     */
    SAMMifarePlusVirtualCardSupport(0xf2, 14),

    /**
     * Выбор виртуальной карты.
     */
    SAMMifarePlusVirtualCardSelect(0xf3, 3),

    /**
     * Чтение данных.
     */
    SAMMifarePlusReadData(0xf4, 5, DataInfo.ofDynamic(4, 2)),

    /**
     * Запись данных.
     */
    SAMMifarePlusWriteData(0xf5, 3),

    /**
     * Чтение нескольких блоков SL2.
     */
    SAMMifarePlusMultiBlockRead(0xf6, 5, DataInfo.ofDynamic(4, 2)),

    /**
     * Запись нескольких блоков SL2.
     */
    SAMMifarePlusMultiBlockWrite(0xf7, 3),

    /**
     * Запись данных персонализации в карту.
     */
    SAMMifarePlusWritePerso(0xf8, 3),

    /**
     * Поиск релейной атаки.
     */
    SAMMifarePlusProximityCheck(0xf9, 3),

    /**
     * Персонализация карты.
     */
    SAMMifarePlusCommitPerso(0xfa, 3),

    /**
     * Смена ключа.
     */
    SAMMifarePlusChangeKey(0xfd, 3),

    ;

    /**
     * Адрес регистра команды.
     */
    private final byte[] address;

    /**
     * Получаемое количество байт полезной нагрузки.
     */
    private final int responseDataLength;

    /**
     * Информация о данных ответа.
     */
    private final DataInfo dataInfo;

    /**
     * Создание команды по работе SAM-модуля с Mifare Plus.
     * @author Namespace Stedd
     * @param address адрес регистра команды
     * @param responseDataLength получаемое количество байт полезной нагрузки
     */
    SamMifarePlusCommand(int address, int responseDataLength) {
        this.address = ExoNumber.toByteArray(address, true);
        this.responseDataLength = responseDataLength;
        this.dataInfo = DataInfo.ofStatic();
    }

    /**
     * Создание команды по работе SAM-модуля с Mifare Plus.
     * @author Namespace Stedd
     * @param address адрес регистра команды
     * @param responseDataLength получаемое количество байт полезной нагрузки
     * @param dataInfo информация о данных ответа
     */
    SamMifarePlusCommand(int address, int responseDataLength, DataInfo dataInfo) {
        this.address = ExoNumber.toByteArray(address, true);
        this.responseDataLength = responseDataLength;
        this.dataInfo = dataInfo;
    }

    /**
     * Получение типа ответа.
     * @author Namespace Stedd
     * @return тип ответа
     */
    @Override
    public AnswerType getAnswerType() {
        return this.dataInfo.getType();
    }

    /**
     * Получение адреса регистра команды.
     * @author Namespace Stedd
     * @return адрес регистра команды
     */
    @Override
    public byte[] getAddress() {
        return this.address;
    }

    /**
     * Получение получаемого количества байт полезной нагрузки.
     * @author Namespace Stedd
     * @return получаемое количество байт полезной нагрузки
     */
    @Override
    public int getResponseDataLength() {
        return this.responseDataLength;
    }

    /**
     * Получение информации о данных ответа.
     * @author Namespace Stedd
     * @return информация о данных ответа
     */
    @Override
    public DataInfo getDataInfo() {
        return this.dataInfo;
    }

}
