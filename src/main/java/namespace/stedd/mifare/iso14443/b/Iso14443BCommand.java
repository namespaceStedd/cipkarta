package namespace.stedd.mifare.iso14443.b;

import namespace.stedd.data.type.ExoNumber;
import namespace.stedd.mifare.MifareCmd;

/**
 * Перечисление команд по управлению картами типа B стандарта ISO 14443.
 * @author Namespace Stedd
 */
public enum Iso14443BCommand implements MifareCmd {

    /**
     * Установка параметров протокола в данном сеансе связи с картой типа В.
     */
    AttribB(0x54, 2, DataInfo.ofDynamic(2, 1)),

    /**
     * Перевод активной карты типа B в состояние Halt.
     */
    HaltB(0x55, 1),

    /**
     * Активация карт типа B, находящихся в состоянии Idle.
     */
    ActivateIdleB(0x56, 1, DataInfo.ofDynamic(2, 11, false)),

    /**
     * Активация карт типа B, находящихся в состоянии Halt.
     */
    ActivateWakeupB(0x57, 1, DataInfo.ofDynamic(2, 11, false)),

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
     * Создание команды по управлению картами типа B стандарта ISO 14443.
     * @author Namespace Stedd
     * @param address адрес регистра команды
     * @param responseDataLength получаемое количество байт полезной нагрузки
     */
    Iso14443BCommand(int address, int responseDataLength) {
        this.address = ExoNumber.toByteArray(address, true);
        this.responseDataLength = responseDataLength;
        this.dataInfo = DataInfo.ofStatic();
    }

    /**
     * Создание команды по управлению картами типа B стандарта ISO 14443.
     * @author Namespace Stedd
     * @param address адрес регистра команды
     * @param responseDataLength получаемое количество байт полезной нагрузки
     * @param dataInfo данных ответа
     */
    Iso14443BCommand(int address, int responseDataLength, DataInfo dataInfo) {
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
