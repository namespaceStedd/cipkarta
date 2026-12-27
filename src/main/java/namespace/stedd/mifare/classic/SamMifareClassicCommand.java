package namespace.stedd.mifare.classic;

import namespace.stedd.data.type.ExoCollection;
import namespace.stedd.data.type.ExoNumber;
import namespace.stedd.mifare.MifareCmd;

import java.util.Arrays;

/**
 * Перечисление команд по работе SAM-модуля с Mifare Classic.
 * @author Namespace Stedd
 */
public enum SamMifareClassicCommand implements MifareCmd {

    /**
     * Выполнение аутентификации карты Mifare Classic.
     */
    SAMMifareAuthenticate(0xab, 3),

    /**
     * Чтение блока карты Mifare Classic.
     */
    SAMMifareRead(0xac, 19),

    /**
     * Запись блока карты Mifare Classic.
     */
    SAMMifareWrite(0xad, 3),

    /**
     * Работа с блоком Value карты Mifare Classic.
     */
    SAMMifareValue(0xae, 3),

    /**
     * Смена ключей карты Mifare Classic.
     */
    SAMMifareChangeKey(0xaf, 3),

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
     * Создание команды по работе SAM-модуля с Mifare Classic.
     * @author Namespace Stedd
     * @param address адрес регистра команды
     * @param responseDataLength получаемое количество байт полезной нагрузки
     */
    SamMifareClassicCommand(int address, int responseDataLength) {
        this.address = ExoNumber.toByteArray(address, true);
        this.responseDataLength = responseDataLength;
        this.dataInfo = DataInfo.ofStatic();
    }

    /**
     * Создание команды по работе SAM-модуля с Mifare Classic.
     * @author Namespace Stedd
     * @param address адрес регистра команды
     * @param responseDataLength получаемое количество байт полезной нагрузки
     * @param dataInfo данных ответа
     */
    SamMifareClassicCommand(int address, int responseDataLength, DataInfo dataInfo) {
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

    /**
     * Вычисление абсолютного номера блока.
     * <br><br>
     * Секторы за номерами 0..31 содержат 4 блока (относительные номера 0..3).
     * <br>
     * Начиная с 32-го, сектор содержит по 16 блоков (относительные номера 0..15).
     * <br><br>
     * <ol>
     *     Абсолютный номер блока вычисляется следующим образом:
     *     <li>
     *         <абсолютный номер блока> = <номер сектора> * 4 + <номер блока в секторе>
     *     </li>
     *     <li>
     *         Если номер сектора > 32, то прибавляем (<номер сектора> - 32)*12.
     *     </li>
     * </ol>
     * // TODO: Верхний предел sector?
     * // TODO: Перенести и объединить с предыдущей функцией
     * @author Namespace Stedd
     * @param sector номер сектора
     * @param block номер блока в секторе
     * @return абсолютный номер блока
     */
    @Deprecated(since = "now", forRemoval = true)
    public static int computeAbsoluteBlockNumber(int sector, int block) {
        // Если номера выходят за ограничения, возвращаем -1
        if (sector < 0 || block < 0 || sector <= 31 && block > 3 || 32 <= sector && block > 15) {
            return -1;
        }
        // Иначе, начинаем производить расчёт
        return 4 * sector + block + (sector > 32 ? 12 * (sector - 32) : 0);
    }

    /**
     * Проверка UID карты на укладываемость в 4 байта.
     * @author Namespace Stedd
     * @param snr UID карты (для карт с 7-байтовым UID[0..6],
     *            поддерживающих протокол Mifare Standard,
     *            в качестве snr[0..3] использовать байты UID[3..6])
     * @return проверенный UID карты
     */
    public static byte[] validateSnr(byte[] snr) {
        // Проверка UID
        if (snr.length < 4) {
            // TODO: EXLTL С конца 4...
            snr = ExoCollection.leadToLength(4, snr);
        }
        else if (snr.length > 4) {
            snr = Arrays.copyOfRange(snr, snr.length - 4, snr.length);
        }
        return snr;
    }

}
