package namespace.stedd.mifare.iso15693;

import namespace.stedd.mifare.MifareCmd;

import static namespace.stedd.mifare.MifareCmd.AnswerType.*;

/**
 * Перечисление команд по управлению метками стандарта ISO 15693.
 * @author Namespace Stedd
 */
public enum Iso15693Command implements MifareCmd {

    /**
     * Инвентаризация меток 15693.
     */
    FindAllTags15693(3, DynamicDataInfo.of(2, 2), DynamicLength, (byte) 0x30),

    /**
     * Единичная инвентаризация меток.
     */
    Inventory15693(3, DynamicDataInfo.of(2, 2), DynamicLength, (byte) 0x31),

    /**
     * Перевод метки 15693 в состояние QUIET.
     */
    StayQuiet15693(1, NOT_DYNAMIC, StaticLength, (byte) 0x32),

    ;

    /**
     * Адрес регистра команды.
     */
    private final byte[] address;

    /**
     * Тип ответа.
     */
    private final AnswerType type;

    /**
     * Получаемое количество байт полезной нагрузки.
     */
    private final int responseDataLength;

    /**
     * Информация о динамических данных.
     */
    private final DynamicDataInfo dynamicDataInfo;

    /**
     * Создание команды по управлению картами типа A стандарта ISO 14443.
     * @author Namespace Stedd
     * @param responseDataLength получаемое количество байт полезной нагрузки
     * @param dynamicDataInfo информация о динамических данных
     * @param type тип ответа
     * @param address адрес регистра команды
     */
    Iso15693Command(int responseDataLength, DynamicDataInfo dynamicDataInfo, AnswerType type, byte... address) {
        this.address = address;
        this.type = type;
        this.responseDataLength = responseDataLength;
        this.dynamicDataInfo = dynamicDataInfo;
    }

    /**
     * Получение типа ответа.
     * @author Namespace Stedd
     * @return тип ответа
     */
    @Override
    public AnswerType getAnswerType() {
        return this.type;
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
     * Получение информации о динамических данных.
     * @author Namespace Stedd
     * @return информация о динамических данных
     */
    @Override
    public DynamicDataInfo getDynamicDataInfo() {
        return this.dynamicDataInfo;
    }

    /**
     * Проверка корректности пришедшего ответа.
     * @author Namespace Stedd
     * @param response пришедший ответ
     * @return корректность пришедшего ответа
     */
    @Override
    public boolean isAnswerCorrect(byte... response) {
        return MifareCmd.isAnswerCorrect(this, response);
    }

}
