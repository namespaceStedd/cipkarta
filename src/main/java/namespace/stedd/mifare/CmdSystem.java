package namespace.stedd.mifare;

import namespace.stedd.data.type.ExoByte;

import java.util.Arrays;

import static namespace.stedd.mifare.RfidAnswer.MI_OK;

/**
 * Система команд.
 * @author Namespace Stedd
 */
public abstract class CmdSystem {

    /**
     * Считыватель Mifare.
     */
    protected final MifareReader reader;

    /**
     * Создание системы команд.
     * @author Namespace Stedd
     * @param reader считыватель Mifare.
     */
    protected CmdSystem(MifareReader reader) {
        this.reader = reader;
    }

    /**
     * Проверка корректности пришедшего ответа.
     * @author Namespace Stedd
     * @param cmd отправляемая команда
     * @param response пришедший ответ
     * @return корректность пришедшего ответа
     */
    protected static boolean isAnswerCorrect(MifareCmd cmd, byte... response) {
        int cmdAddressLength = cmd.getAddress().length;
        return response.length == cmdAddressLength + cmd.getResponseDataLength() &&
                response[cmdAddressLength] == MI_OK.getCode();
    }

    /**
     * Выполнение команды с возвращением успешности выполнения.
     * @author Namespace Stedd
     * @param cmd исполняемая команда
     * @param data дополнительные данные команды
     * @return успешность выполнения команды
     */
    protected boolean applied(MifareCmd cmd, byte... data) {
        byte[] request = ExoByte.mergeByteArrays(
                cmd.getAddress(),
                data
        );
        byte[] response = this.reader.receiveResponse(request);
        return cmd.isAnswerCorrect(response);
    }

    /**
     * Выполнение команды с возвращением однобайтового значения.
     * @author Namespace Stedd
     * @param cmd исполняемая команда
     * @param data дополнительные данные команды
     * @return результат команды – один байт
     */
    public byte getByte(MifareCmd cmd, byte... data) {
        byte[] request = ExoByte.mergeByteArrays(
                cmd.getAddress(),
                data
        );
        byte[] response = this.reader.receiveResponse(request);
        int startDataIndex = cmd.getAddress().length + 1;
        return cmd.isAnswerCorrect(response) ?
                response[startDataIndex] :
                0x00;
    }

    /**
     * Выполнение команды с возвращением массива данных.
     * @author Namespace Stedd
     * @param cmd исполняемая команда
     * @param data дополнительные данные команды
     * @return результат команды – массив данных
     */
    protected byte[] getData(MifareCmd cmd, byte... data) {
        byte[] request = ExoByte.mergeByteArrays(
                cmd.getAddress(),
                data
        );
        byte[] response = this.reader.receiveResponse(request);
        int cmdAddressLength = cmd.getAddress().length,
                correctResponseLength = cmdAddressLength + cmd.getResponseDataLength(),
                startDataIndex = cmdAddressLength + 1;
        // Ожидаем 5 байт
        // Команда 2 байта
        // Индекс, получается, 2 байта команды + 1 байт ACK = 3
        // Соответственно, полезная нагрузка = 5 + 2 = 7 - 3 = 4
        return cmd.isAnswerCorrect(response) ?
                Arrays.copyOfRange(response, startDataIndex, response.length) :
                new byte[correctResponseLength - startDataIndex];
    }

    /**
     * Выполнение команды с возвращением массива динамических данных.
     * @author Namespace Stedd
     * @param cmd исполняемая команда
     * @param data дополнительные данные команды
     * @return результат команды – массив динамических данных
     */
    protected byte[] getDynamicDataOnly(MifareCmd cmd, byte... data) {
        // Формирование и отправка запроса, получение ответа
        byte[] request = ExoByte.mergeByteArrays(
                cmd.getAddress(),
                data
        );
        byte[] response = this.reader.receiveResponse(request);
        // Если ответ некорректный
        // Определение количества байт ответа, очертание границ
        int cmdAddressLength = cmd.getAddress().length,
                correctResponseLength = cmdAddressLength + cmd.getResponseDataLength(),
                startDataIndex = cmdAddressLength + 1;
        MifareCmd.DynamicDataInfo dynamicDataInfo = cmd.getDynamicDataInfo();
        // Получение полезной нагрузки ответа
        return cmd.isAnswerCorrect(response) && dynamicDataInfo.actual ?
                Arrays.copyOfRange(response, dynamicDataInfo.ordinal + dynamicDataInfo.lengthOfDataLength, response.length) :
                new byte[correctResponseLength - startDataIndex];
    }

}
