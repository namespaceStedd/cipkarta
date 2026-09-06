package namespace.stedd.mifare.iso14443.b;

import namespace.stedd.mifare.MifareCmd;

import static namespace.stedd.mifare.MifareCmd.AnswerType.*;

/**
 * Перечисление команд по управлению картами типа B стандарта ISO 14443.
 * @author Namespace Stedd
 */
public enum Iso14443BCommand implements MifareCmd {

    /**
     * Установка параметров протокола в данном сеансе связи с картой типа В.
     */
    AttribB(2, DynamicDataInfo.of(2, 1), DynamicLength, (byte) 0x54),

    /**
     * Перевод активной карты типа B в состояние Halt.
     */
    HaltB(1, NOT_DYNAMIC, StaticLength, (byte) 0x55),

    /**
     * Активация карт типа B, находящихся в состоянии Idle.
     */
    ActivateIdleB(1, DynamicDataInfo.of(2, 11, false), DynamicLength, (byte) 0x56),

    /**
     * Активация карт типа B, находящихся в состоянии Halt.
     */
    ActivateWakeupB(1, DynamicDataInfo.of(2, 11, false), DynamicLength, (byte) 0x57),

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
     * Создание команды по управлению картами типа B стандарта ISO 14443.
     * @author Namespace Stedd
     * @param responseDataLength получаемое количество байт полезной нагрузки
     * @param dynamicDataInfo информация о динамических данных
     * @param type тип ответа
     * @param address адрес регистра команды
     */
    Iso14443BCommand(int responseDataLength, DynamicDataInfo dynamicDataInfo, AnswerType type, byte... address) {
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
